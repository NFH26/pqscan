"""One probe per protocol, one result shape for all of them.

Architecture, deliberately small:

    port_map.yaml  ->  protocol name  ->  PROBES[name]  ->  HostFinding  ->  Scorer  ->  Reporter

A probe's only job is to observe an endpoint and describe what it found in the shared
HostFinding shape. It never scores, never formats and never knows about reports. Everything
downstream works on HostFinding and never learns which protocol produced it.

To add a protocol (IKE, S/MIME, a database wire protocol):
  1. write `async def probe_x(target, context) -> HostFinding` here or in its own module,
  2. add its algorithm classifications to the rule profile,
  3. register it in PROBES and give it a port in port_map.yaml.
Nothing else changes.
"""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, cast

from pqc_scan import profile as rule_files
from pqc_scan import revocation
from pqc_scan.collectors import CLOSED_DURING_HANDSHAKE, HostObservation, NativeTLSCollector
from pqc_scan.domain_probe import DOMAIN_CHECKS, DomainObservation, probe_domain
from pqc_scan.ike_probe import HYBRID_CHOSEN, probe_ike
from pqc_scan.models import CertificateData, HostFinding, Target, listed, shown_name
from pqc_scan.netutil import close_quietly
from pqc_scan.parsers import RuleEngine, parse_certificate_pem
from pqc_scan.revocation import RevocationChecker
from pqc_scan.ssh_probe import probe_ssh
from pqc_scan.tls_probe import (
    DEEP_CIPHER_SUITES,
    DEEP_SIGNATURE_SCHEMES,
    SUITE_PROBES_TIMEOUTS,
    deep_groups,
    enumerate_cipher_suites,
    with_brainpool,
)

# When the host's budget runs out, by the event loop's clock. Set by run_probe for the task
# that probes one host, so a phase can keep inside what is left. None outside run_probe.
_HOST_ENDS: ContextVar[float | None] = ContextVar("host_ends", default=None)


def best_supported_group(groups: list[str], engine: RuleEngine) -> str | None:
    """Strongest group the endpoint will accept, as the rule profile ranks them.

    Ranked by the profile's own order of classifications, so a group added to the YAML, or a
    standard that orders things differently, needs no code change.

    This lives with the probe, not in the scan loop. It is derived from what the probe
    observed, so computing it in the CLI meant every other caller - the library API, the
    self-test - silently got a finding with the field unset, and the "can do better than it
    does" marker never fired for them.
    """
    if not groups:
        return None
    return min(
        groups,
        key=lambda name: (engine.preference(engine.classify_key_exchange(name)), name),
    )


@dataclass
class ProbeContext:
    """Everything a probe needs that is not the target itself."""

    engine: RuleEngine
    timeout: float = 10.0
    verbose: bool = False
    no_pq_probe: bool = False
    # Off by default: enumerating suites means one connection per suite, which is slow and
    # looks aggressive. Worth it when you need to know what a server ACCEPTS, not prefers.
    enumerate_ciphers: bool = False
    # Ceiling on the WHOLE of one host, as a multiple of `timeout`. Each phase has its own
    # timeout and they compose: an IKE cookie retry inside an INVALID_KE retry, or fourteen
    # sequential DKIM lookups, could otherwise hold a slot for minutes. A host that overruns
    # is reported as timed out, which is true, rather than quietly stalling the scan.
    host_budget_multiplier: float = 6.0
    # Shared across hosts on purpose: one certificate can serve many endpoints, and the
    # inventory records every usage. Probes only ever ADD to it.
    certificates: dict[str, CertificateData] = field(default_factory=dict)
    # Asks each certificate's CA whether it was revoked (--revocation). None, the default, asks
    # nobody: the addresses are in the certificates, so they are hosts the user did not name.
    revocation: RevocationChecker | None = None
    # The resolver PQScan's own DNS queries go to (--resolver). None is the system's. Host
    # names of the endpoints themselves are always looked up the system's way.
    resolver: str | None = None
    # What each resolver was found to return (common.yaml, resolver_checks), asked once a run.
    resolver_checks: dict[Any, Any] = field(default_factory=dict)


def _best(entries: list[dict], engine: RuleEngine) -> str | None:
    """Strongest algorithm in a role, by classification."""
    if not entries:
        return None
    return min(entries, key=lambda item: engine.severity(item["classification"]))["name"]


def _tls_signature_scheme_result(
    observation: HostObservation, engine: RuleEngine,
) -> tuple[dict[str, str], list[str], list[str]]:
    """Translate a TLS 1.2 signature observation into report data and any validation failure."""
    status = observation.tls_signature_scheme_status
    if not status:
        return {}, [], []

    details = {"tls_signature_scheme_status": status}
    if observation.tls_signature_scheme:
        details["tls_signature_scheme"] = observation.tls_signature_scheme
    if observation.tls_signature_scheme_reason:
        details["tls_signature_scheme_reason"] = observation.tls_signature_scheme_reason

    findings: list[str] = []
    failures: list[str] = []
    if status == "not_observed":
        why = observation.tls_signature_scheme_reason or "the server did not answer the signature probe"
        findings.append(f"{engine.cite('tls_signature_scheme')} (not observed: {why})")
    elif status == "observed":
        classification = engine.classify_tls_signature_scheme(observation.tls_signature_scheme or "")
        details["tls_signature_scheme_classification"] = classification
        if classification == engine.unknown_class:
            scheme = observation.tls_signature_scheme or "the selected scheme has no name"
            findings.append(
                f"{engine.cite('tls_signature_scheme')} "
                f"(not observed: the profile has no classification for {scheme})"
            )
        elif engine.is_not_accepted(classification):
            failures.append("tls_signature_not_accepted")
    return details, findings, failures


async def _revocation(
    target: Target, context: ProbeContext, engine: RuleEngine, fingerprints: list[str], peer: str | None,
) -> tuple[list[dict[str, str]], list[str], list[str]]:
    """What the CAs say of the certificates a server sent: the rows for the observations, what
    was not observed, and the finding for those that were revoked."""
    chain = [context.certificates[item] for item in dict.fromkeys(fingerprints)]
    if context.revocation is None or not chain:
        return [], [], []
    host_ends = _HOST_ENDS.get()
    left = host_ends - asyncio.get_running_loop().time() - 1.0 if host_ends is not None else revocation.HOST_SECONDS
    answers = await context.revocation.check([item.der for item in chain if item.der is not None], peer, left)
    rows: list[dict[str, str]] = []
    revoked: list[str] = []
    unread: list[str] = []
    for index, answer in answers:
        name = f"{engine.certificate_role(index, chain[index])} {shown_name(chain[index])}"
        rows.append({"certificate": name, "status": answer.status, **{
            key: value for key, value in (("source", answer.source), ("since", answer.since), ("reason", answer.reason)) if value
        }})
        if answer.status == revocation.REVOKED:
            revoked.append(f"{name}, by {answer.source}" + (f", since {answer.since}" if answer.since else ""))
        elif answer.status == revocation.NOT_OBSERVED:
            unread.append(f"{name}, {answer.reason}")
    return (
        rows,
        [f"{engine.cite(revocation.NOTE)} (not observed: {listed(unread)})"] if unread else [],
        [f"{engine.cite(revocation.FINDING)}: {listed(revoked)}"] if revoked else [],
    )


async def probe_tls(target: Target, context: ProbeContext) -> HostFinding:
    # Key exchange is judged at the target's level. Certificates are parsed with the base
    # rules below, because the inventory lists each one once whatever level its hosts are at.
    engine = context.engine.for_target(target)
    signature_scheme_check = engine.check_on("tls.signature_scheme")
    collector = NativeTLSCollector(
        timeout=context.timeout, no_pq_probe=context.no_pq_probe, verbose=context.verbose,
        groups=engine.probe_groups(),
        signature_scheme_check=signature_scheme_check,
        approved_versions=(
            list(engine.rules["tls"]["approved_versions"]) if engine.check_on("tls.accepted_versions") else None
        ),
        safe_prime_check=engine.check_on("tls.dh_safe_prime"),
        new_client_groups=(engine.rules.get("tls") or {}).get("new_client_groups"),
    )
    observation = await collector.collect_tls(target)
    # On the obsolete-TLS path the handshake never completes, so tls_version is None while
    # max_supported_tls holds what the server would actually speak. That is the version the
    # readiness verdict must be based on.
    effective_version = observation.tls_version or observation.max_supported_tls
    # Below TLS 1.3 the cipher suite names the key exchange. Where that settles the group
    # (RSA key transport), no measurement is missing, so the host is not left as "unknown":
    # that word means "could not measure", and it hid exactly the servers with no forward
    # secrecy.
    negotiated_group = observation.negotiated_group
    if negotiated_group in (None, "", "unknown"):
        named = rule_files.suite_key_exchange(observation.cipher_suite, effective_version)
        if named and named[1]:
            negotiated_group = named[1]
    # Encrypt-then-MAC is asked about only where a profile has the rule and the server chose
    # a CBC suite below TLS 1.3 that the profile lists. The key is absent from the
    # observations otherwise, so a profile without the rule sends nothing more and reports
    # nothing more.
    encrypt_then_mac: dict[str, bool | None] = {}
    if engine.asks_encrypt_then_mac(observation.cipher_suite, effective_version):
        encrypt_then_mac["encrypt_then_mac"] = await collector.encrypt_then_mac(target, observation.cipher_suite)
    pq_groups, pq_status, probe_errors = await collector.probe_pq_groups(
        target, effective_version, negotiated_group, observation.supported_groups
    )
    errors = list(observation.errors) + probe_errors

    fingerprints: list[str] = []
    usage = f"{target.hostname}:{target.port} ({target.protocol})"
    for pem in observation.pems:
        try:
            certificate = parse_certificate_pem(pem, context.engine)
        except Exception as error:  # a malformed certificate must not lose the whole host
            errors.append(f"Cert parse error: {error}")
            continue
        stored = context.certificates.setdefault(certificate.fingerprint_sha256, certificate)
        # A retry under a sniffed protocol, or a re-run, would otherwise append the same
        # endpoint twice and double-count it in the CBOM's used-by list - the one field that
        # makes the document actionable.
        if usage not in stored.usages:
            stored.usages.append(usage)
        fingerprints.append(certificate.fingerprint_sha256)

    accepted_suites: list[str] = []
    unanswered_suites: list[str] = []
    none_answered = False
    tls12_unheard = False
    enumerate_suites = context.enumerate_ciphers
    if enumerate_suites and observation.tls_version == "TLSv1.3":
        # TLS 1.3 negotiates its own few suites. What is worth listing is the TLS 1.2 suites
        # the server still takes from a client with nothing newer. One question first: a
        # server that refuses TLS 1.2 has none, and one that does not answer is not asked
        # about each suite in turn.
        if "TLSv1.2" in observation.older_versions_accepted:
            takes_tls12: bool | None = True
        elif "TLSv1.2" in observation.older_versions_not_observed:
            takes_tls12 = None
        else:
            takes_tls12 = await collector.accepts_version(target, "TLSv1.2")
        tls12_unheard = takes_tls12 is None
        enumerate_suites = bool(takes_tls12)
    accepted_encrypt_then_mac: dict[str, bool | None] = {}
    accepted_dhe: dict[str, str | None] = {}
    prime_observations: dict[str, str] = {}
    tls12_groups: dict[str, list[str]] = {}
    stapling: dict[str, bool | None] = {}
    if enumerate_suites:
        # Below 1.3 this tells you everything: which weak suites survive in the config behind
        # a strong default. The offers and the questions below share one deadline, inside
        # what is left of the host's budget, so a server that stalls on each offer costs part
        # of the budget and not the host.
        loop = asyncio.get_running_loop()
        allowed = SUITE_PROBES_TIMEOUTS * context.timeout
        host_ends = _HOST_ENDS.get()
        if host_ends is not None:
            allowed = min(allowed, host_ends - loop.time() - 1.0)   # a second for the rest
        deep_ends = loop.time() + allowed
        accepted_suites, refused, unanswered_suites = await enumerate_cipher_suites(
            target.hostname, target.port, timeout=context.timeout,
            protocol=target.protocol, starttls_prelude=collector._perform_starttls,
            suites=DEEP_CIPHER_SUITES, deadline=allowed, signature_schemes=DEEP_SIGNATURE_SCHEMES,
            groups=with_brainpool(deep_groups()),
        )
        none_answered = bool(unanswered_suites) and not accepted_suites and not refused
        # A CBC suite the server accepts and the profile lists is accepted only with
        # encrypt-then-MAC (NCS2-4-3-3 footnote 24), so each one is asked about. One the
        # server picks was asked about above, and one the profile does not list is a finding
        # already, whatever its MAC. The codepoint comes from the --deep list, so a suite name
        # reported any other way is never looked up there.
        listed_for = "TLSv1.2" if effective_version == "TLSv1.3" else effective_version or ""
        picked = rule_files.suite_iana_name(observation.cipher_suite)
        codes = {name: code for code, name in DEEP_CIPHER_SUITES.items()}
        for suite in accepted_suites:
            if suite != picked and suite in codes and engine.asks_encrypt_then_mac(suite, listed_for):
                accepted_encrypt_then_mac[suite] = await collector.encrypt_then_mac(
                    target, suite, timeout=deep_ends - loop.time(), code=codes[suite],
                )
        # An accepted DHE suite is only as strong as the server's modulus, which a profile
        # judges by size: under the ISM 2048 bits, or 3072 at SECRET and TOP SECRET (ISM-0472,
        # ISM-1759). One more connection reads it, within the same deadline. Not where the
        # server picked DHE (that modulus is the key exchange, judged already), and not where
        # the profile's list leaves out every DHE suite it accepts: those are findings already.
        dhe_suites = [
            suite for suite in accepted_suites
            if (rule_files.suite_key_exchange(suite, "TLSv1.2") or ("",))[0] == "dhe"
        ]
        dhe_unread = bool(dhe_suites) and not rule_files.MEASURED_DHE.fullmatch(negotiated_group or "")
        if (
            dhe_unread and engine.check_on("tls.accepted_suites")
            and (
                not engine.check_on("tls.cipher_suites")
                or any(engine.suite_accepted(suite, listed_for) for suite in dhe_suites)
            )
        ):
            accepted_dhe["accepted_dhe_group"] = await collector.dhe_group(target, timeout=deep_ends - loop.time())
        # Whether that prime is a safe one is asked wherever the profile has the rule, even if
        # its list leaves the suites out: the prime is a requirement of its own.
        if dhe_unread and engine.check_on("tls.dh_safe_prime"):
            modulus = await collector.accepted_dhe(target, timeout=deep_ends - loop.time())
            prime_status, prime_reason = await collector.judge_prime(modulus, deep_ends - loop.time())
            prime_observations = {
                key: value for key, value in (
                    ("dh_prime_status", prime_status), ("dh_prime_reason", prime_reason),
                    ("dh_prime_accepted", modulus.group),
                ) if value
            }
        # The curves the server takes from a TLS 1.2 client. Not asked where no ECDHE suite can
        # be in use: there is no curve then.
        ecdhe = any(
            (rule_files.suite_key_exchange(suite, "TLSv1.2") or ("",))[0] == "ecdhe"
            for suite in [*accepted_suites, *unanswered_suites]
        )
        if engine.check_on("tls.accepted_groups"):
            leaf = context.certificates.get(fingerprints[0]) if fingerprints else None
            taken, unclear = await collector.tls12_groups(
                target, None if effective_version == "TLSv1.3" else negotiated_group, accepted_suites,
                leaf.pub_key_curve if leaf and leaf.pub_key_algo == "ECDSA" else None, deep_ends - loop.time(),
            ) if ecdhe else ([], [])
            tls12_groups["accepted_tls12_groups"] = taken
            if unclear:
                tls12_groups["accepted_tls12_groups_unanswered"] = unclear
        # Shown and not judged: no standard here asks a server to staple.
        if engine.check_on("certificate.ocsp_stapling") and accepted_suites:
            stapling["ocsp_stapled"] = await collector.staples_ocsp(target, accepted_suites, deep_ends - loop.time())

    revocation_rows, revocation_notes, revocation_failures = await _revocation(target, context, engine, fingerprints, observation.peer)

    # The post-quantum groups whose capability probe got no answer, where that leaves the
    # question open: the group in use is not post-quantum and no probe found one supported.
    pq_unheard = (
        [group for group in observation.groups_not_observed if group in collector.pq_groups]
        if pq_status == "not_supported" else []
    )

    signature_observations: dict[str, str] = {}
    signature_findings: list[str] = []
    signature_failures: list[str] = []
    if signature_scheme_check:
        signature_observations, signature_findings, signature_failures = (
            _tls_signature_scheme_result(observation, engine)
        )
    validation_failures = [*observation.validation_failures, *signature_failures, *revocation_failures]
    older_version_observations = {
        key: names for key, names in (
            ("older_versions_accepted", observation.older_versions_accepted),
            ("older_versions_not_observed", observation.older_versions_not_observed),
        ) if names
    }
    groups_unanswered = observation.groups_unanswered if engine.check_on("tls.accepted_groups") else []
    if engine.check_on("tls.dh_safe_prime") and observation.dh_prime_status:
        prime_observations["dh_prime_status"] = observation.dh_prime_status
        if observation.dh_prime_reason:
            prime_observations["dh_prime_reason"] = observation.dh_prime_reason

    return HostFinding(
        target=target,
        service="tls",
        accepted_cipher_suites=accepted_suites,
        version=observation.tls_version,
        tls_version=observation.tls_version,
        cipher_suite=observation.cipher_suite,
        observations={
            "tls_version": observation.tls_version,
            "cipher_suite": observation.cipher_suite,
            "negotiated_group": negotiated_group,
            **encrypt_then_mac,
            # --deep: each accepted CBC suite the profile lists, and whether it has encrypt-then-MAC.
            **({"accepted_encrypt_then_mac": accepted_encrypt_then_mac} if accepted_encrypt_then_mac else {}),
            # --deep: the modulus of the DHE suites the server accepts, where it was asked for.
            **accepted_dhe,
            **signature_observations,
            # Only present when there is something to say, so a row that was not asked, or
            # whose server refused every older version, looks as it always did.
            **older_version_observations,
            **prime_observations,
            **({"accepted_groups_unanswered": groups_unanswered} if groups_unanswered else {}),
            # --deep: the curves the server takes on TLS 1.2, those it gave no clear answer
            # about, and whether it staples an OCSP response there.
            **tls12_groups,
            **stapling,
            # --revocation: what the CA of each certificate said, in the order of the chain.
            **({"revocation": revocation_rows} if revocation_rows else {}),
            **({"accepted_suites_tls12_not_observed": True} if tls12_unheard else {}),
            # Only present when the validating connection gave no answer, so a finding that
            # was validated looks as it always did.
            **(
                {"certificate_validation_not_observed": observation.validation_not_observed}
                if observation.validation_not_observed else {}
            ),
            # Only where the key exchange is still unknown: a suite that names it (RSA key
            # transport) settles it whatever the probe heard.
            **(
                {"key_exchange_not_observed": observation.key_exchange_not_observed}
                if observation.key_exchange_not_observed and negotiated_group in (None, "", "unknown") else {}
            ),
            **({"post_quantum_support_not_observed": pq_unheard} if pq_unheard else {}),
            # Only where the profile names groups new to clients and the server supports one: what
            # it picks for a client that offers it.
            **({"new_client_group": observation.new_client_group} if observation.new_client_group else {}),
            **({"new_client_group_not_observed": True} if observation.new_client_group_not_observed else {}),
            # --deep: the suites whose single-suite offer got no answer, and whether none did.
            **(
                {"accepted_suites_not_observed": unanswered_suites, "accepted_suites_none_answered": none_answered}
                if unanswered_suites else {}
            ),
        },
        rule_findings=[*signature_findings, *revocation_notes],
        not_testable_reason=_not_testable(errors, context.no_pq_probe),
        negotiated_group=negotiated_group,
        pq_groups_supported=pq_groups,
        pq_status=pq_status,
        pq_groups_offered=collector.pq_groups,
        groups_supported=observation.supported_groups,
        best_supported_group=best_supported_group(observation.supported_groups, engine),
        probe_method="native",
        certificate_fingerprints=fingerprints,
        handshake_errors=errors,
        validation_failures=validation_failures,
        obsolete_tls_only=observation.obsolete_tls_only,
        max_supported_tls=observation.max_supported_tls,
    )


async def probe_ssh_target(target: Target, context: ProbeContext) -> HostFinding:
    engine = context.engine.for_target(target)
    observation = await probe_ssh(target.hostname, target.port, context.timeout)

    def classify(category: str, names: list[str]) -> list[dict]:
        return [
            {
                "name": name,
                "classification": engine.classify_ssh(category, name),
                # SSH servers advertise everything they accept, so each entry is "offered".
                # The client chooses, which is why offering a weak algorithm is itself a
                # finding under ISM-0471 rather than only a risk when it is selected.
                "in_use": False,
            }
            for name in names
            if not engine.ssh_ignored(name)
        ]

    algorithms = {
        "key_exchange": classify("key_exchange", observation.kex_algorithms),
        "signature": classify("host_keys", observation.host_key_algorithms),
        "cipher": classify("ciphers", observation.ciphers),
        "mac": classify("macs", observation.macs),
    }
    # The method taken as the endpoint's key exchange: the best class on offer, and within
    # it a method the scan can measure before one it cannot.
    best_kex = min(
        algorithms["key_exchange"],
        key=lambda item: (engine.severity(item["classification"]), engine.ssh_not_measured(item["name"]) is not None),
        default={"name": None},
    )["name"]

    approved_versions = engine.rules.get("ssh", {}).get("approved_protocol_versions", [])
    errors = list(observation.errors)
    validation_failures = []
    if (
        engine.check_on("ssh.version")
        and observation.protocol_version and approved_versions
        and observation.protocol_version not in approved_versions
    ):
        # ISM-1506: the use of SSH version 1 is disabled for SSH connections.
        validation_failures.append("ssh_version_not_approved")

    return HostFinding(
        target=target,
        service="ssh",
        version=f"SSH-{observation.protocol_version}" if observation.protocol_version else None,
        cipher_suite=_best(algorithms["cipher"], engine),
        algorithms=algorithms,
        observations={"banner": observation.banner, "software": observation.software},
        not_testable_reason=observation.not_testable_reason,
        negotiated_group=best_kex or "unknown",
        groups_supported=[item["name"] for item in algorithms["key_exchange"]],
        probe_method="native",
        handshake_errors=errors,
        validation_failures=validation_failures,
    )


async def probe_ipsec(target: Target, context: ProbeContext) -> HostFinding:
    """Assess an IKEv2 responder against the ISM's IPsec controls."""
    engine = context.engine.for_target(target)
    # 0 means "not specified"; anything else is what the operator or the port map chose, and
    # a genuine IKE responder on a non-standard port must not be silently redirected to 500.
    port = target.port or 500
    hybrid = engine.check_on("ipsec.additional_key_exchange")
    observation = await probe_ike(target.hostname, port, context.timeout, hybrid=hybrid)

    def entry(category: str, name: str | None, key_bits: int | None = None) -> list[dict]:
        if not name:
            return []
        return [{
            "name": name,
            "classification": engine.classify_ipsec(category, name, key_bits),
            # Unlike SSH, IKEv2 returns the ONE proposal the responder chose, so every
            # transform here is actually in use rather than merely offered.
            "in_use": True,
        }]

    # A hybrid is one key exchange with two halves, judged as a pair. The probe reports one only
    # where the gateway took exactly what was offered: one ML-KEM as ADDKE1.
    key_exchange = entry("dh_groups", observation.dh_group)
    group = observation.dh_group
    if hybrid and observation.hybrid_offer == HYBRID_CHOSEN:
        kem = observation.additional_key_exchange[0][1]
        group = f"{observation.dh_group}+{kem}"
        key_exchange = [{
            "name": group, "classification": engine.classify_ike_hybrid(observation.dh_group, kem), "in_use": True,
        }]
    algorithms = {
        "key_exchange": key_exchange,
        "cipher": entry("encryption", observation.encryption, observation.encryption_key_bits),
        "mac": entry("integrity", observation.integrity),
        "prf": entry("prf", observation.prf),
    }

    rules = engine.rules.get("ipsec", {})
    validation_failures: list[str] = []
    rule_findings: list[str] = []

    if observation.responded:
        if engine.check_on("ipsec.version") and observation.version_major not in rules["approved_versions"]:
            # ISM-1233: IKE version 2 is used for key exchange when establishing IPsec.
            validation_failures.append("ike_version_not_approved")
            rule_findings.append(engine.cite("ike_version_not_approved"))
        if (
            engine.check_on("ipsec.encryption_family")
            and observation.encryption and not engine.in_required_family("ipsec", observation.encryption)
        ):
            # ISM-1771 prefers ENCR_AES_GCM_16.
            rule_findings.append(engine.cite("ipsec_encryption_not_aes_gcm"))
        none_only_with = rules.get("integrity_none_only_with")
        if engine.check_on("ipsec.integrity") and observation.integrity == "NONE":
            if not rule_files.is_aead_transform(observation.encryption):
                # Without an AEAD cipher, NONE means no integrity protection at all, which
                # the transform name alone would hide.
                validation_failures.append("ipsec_no_integrity_without_aead")
                rule_findings.append(engine.cite("ipsec_no_integrity_without_aead"))
            elif none_only_with and not engine.in_family("ipsec", none_only_with, observation.encryption):
                # The transform protects integrity itself, so the exchange is protected. The
                # standard still accepts NONE beside one cipher family only (ISM-0998: "only
                # with AES-GCM"), and this is not it. A finding, and not a weakness that
                # changes the band: the cipher itself is already reported.
                rule_findings.append(engine.cite("ipsec_integrity_none_not_allowed"))

    finding = HostFinding(
        target=target,
        service="ipsec",
        version=f"IKEv{observation.version_major}" if observation.version_major else None,
        cipher_suite=observation.encryption,
        algorithms=algorithms,
        observations={
            "encryption": observation.encryption,
            "encryption_key_bits": observation.encryption_key_bits,
            "prf": observation.prf,
            "integrity": observation.integrity,
            "dh_group": observation.dh_group,
            **({"hybrid_offer": observation.hybrid_offer} if observation.hybrid_offer else {}),
            **({"additional_key_exchange": [f"ADDKE{n}:{name}" for n, name in observation.additional_key_exchange]}
               if observation.hybrid_offer == HYBRID_CHOSEN else {}),
            # The hashes the gateway allows in signatures, where the profile asks. None: no list.
            **({"signature_hashes": observation.signature_hashes}
               if observation.responded and engine.check_on("ipsec.signature_hashes") else {}),
            "notify": observation.notify_errors,
            # Named so the report can say which controls this probe cannot reach, rather
            # than leaving them silently absent.
            "controls_not_observable": rules.get("not_observable", {}),
        },
        not_testable_reason=observation.not_testable_reason,
        negotiated_group=group or "unknown",
        groups_supported=[group] if group else [],
        probe_method="native",
        handshake_errors=list(observation.errors),
        validation_failures=validation_failures,
    )
    finding.rule_findings.extend(rule_findings)
    return finding


async def probe_domain_target(target: Target, context: ProbeContext) -> HostFinding:
    """Assess a domain's email and web transport controls.

    Unlike the other probes this one is not about an endpoint's handshake, so it produces no
    key exchange and no readiness verdict - an organisation's SPF record tells you nothing
    about quantum resistance. It scores on the authentication axis only, and deliberately
    leaves confidentiality unset rather than inventing a number for it.
    """
    engine = context.engine.for_target(target)
    # Only what the profile checks is looked up. A standard with no email controls sends no
    # mail-related DNS queries at all.
    wanted = {label for label in DOMAIN_CHECKS if engine.check_on(f"domain.{label}")}
    observation = await probe_domain(
        target.hostname, context.timeout, wanted, context.resolver, context.resolver_checks
    )

    findings: list[str] = []
    failures: list[str] = []

    def fail(tag: str) -> None:
        failures.append(tag)
        findings.append(tag)

    def unknown(control: str, why: str) -> None:
        """Record a control we could not observe, without charging it as a breach."""
        findings.append(f"{control} (not observed: {why})")

    # With no resolver to ask, every DNS check says so, with the hint to name one.
    no_resolver = observation.dns_not_observed
    for label, why in (
        ("spf", no_resolver or "DNS lookup failed"),
        ("dmarc", no_resolver or "DNS lookup failed"),
        ("mta_sts", no_resolver or "DNS lookup or policy fetch failed"),
        ("hsts", "the site could not be fetched"),
    ):
        if label in wanted and label not in observation.observed:
            unknown(engine.cite(label), why)
    if "dkim" in wanted and no_resolver:
        unknown(engine.cite("dkim"), no_resolver)
    if "dnssec" in wanted and "dnssec" not in observation.observed:
        unknown(engine.cite("dnssec"), observation.dnssec_not_observed or no_resolver or "DNS lookup failed")
    if "ech" in wanted and "ech" not in observation.observed:
        unknown(engine.cite("ech"), observation.ech_not_observed or no_resolver or "DNS lookup failed")

    if observation.not_testable_reason is None:
        if "spf" in observation.observed:
            if not observation.spf:
                fail(engine.cite("spf_absent"))
            elif not observation.spf_hard_fail:
                # ISM-1183 asks for a hard fail. "~all" only soft-fails, so a forged sender
                # is still delivered, which is the outcome the control exists to prevent.
                fail(engine.cite("spf_not_hard_fail"))
        if "dmarc" in observation.observed:
            if not observation.dmarc:
                fail(engine.cite("dmarc_absent"))
            elif observation.dmarc_policy != "reject":
                # ISM-1540 requires that failing email be REJECTED. p=none and p=quarantine
                # both still deliver it somewhere.
                fail(f"{engine.cite('dmarc_policy_not_reject')}: p={observation.dmarc_policy}")
        if "mta_sts" in observation.observed:
            if not observation.mta_sts_dns:
                fail(engine.cite("mta_sts_absent"))
            elif observation.mta_sts_policy_mode != "enforce":
                fail(f"{engine.cite('mta_sts_not_enforcing')}: mode={observation.mta_sts_policy_mode}")
        if "hsts" in observation.observed and not observation.hsts:
            fail(engine.cite("hsts_absent"))
        if "dnssec" in wanted and "dnssec" in observation.observed:
            _judge_dnssec(observation, engine, fail, findings)
        if "ech" in wanted and "ech" in observation.observed:
            _judge_ech(observation, engine, fail, findings)
        if "dkim" in wanted and not observation.dkim_selector and not no_resolver:
            # Not a failure, and not a pass either. A DKIM record lives at a selector name that
            # only appears in a signed message header, so it cannot be enumerated: no key at the
            # common names is absence of evidence. So DKIM was not observed (Nayef, 2026-12-17).
            unknown(engine.cite("dkim"), "no key at common selectors")

    return HostFinding(
        target=target,
        service="domain",
        version="domain",
        observations={
            "spf": observation.spf,
            "spf_hard_fail": observation.spf_hard_fail,
            "dmarc": observation.dmarc,
            "dmarc_policy": observation.dmarc_policy,
            "dkim_selector": observation.dkim_selector,
            "mta_sts": observation.mta_sts_policy_mode if observation.mta_sts_dns else None,
            "hsts": observation.hsts,
            "hsts_max_age": observation.hsts_max_age,
            **(_dnssec_observations(observation) if "dnssec" in wanted else {}),
            **(_ech_observations(observation) if "ech" in wanted else {}),
        },
        not_testable_reason=observation.not_testable_reason,
        negotiated_group="n/a",
        probe_method="native",
        handshake_errors=list(observation.errors),
        validation_failures=failures,
        rule_findings=findings,
    )


def _judge_dnssec(
    observation: DomainObservation, engine: RuleEngine, fail: Callable[[str], None], findings: list[str],
) -> None:
    """The zone against domain.dnssec at the target's level.

    Unsigned, and signed but not linked from the parent, are each a failure where the profile
    requires signing and a note where it does not. A zone that signs is judged on each list the
    profile has: every algorithm, DS digest and NSEC3 hash it publishes must be on it. PQScan did
    not verify the signatures, and no finding says it did.
    """
    rules = (engine.rules.get("domain") or {}).get("dnssec") or {}
    short = {"unsigned": "dnssec_not_signed", "not_linked": "dnssec_not_linked"}.get(observation.dnssec or "")
    if short:
        if rules.get("required"):
            fail(engine.cite(short))
        else:
            findings.append(engine.cite(short, "informational"))
    if observation.dnssec == "unsigned":
        return
    for key, table, list_name, numbers in (
        ("dnssec_algorithm_not_accepted", "algorithms", "accepted_algorithms", observation.dnssec_algorithms),
        ("dnssec_ds_digest_not_accepted", "ds_digests", "accepted_ds_digests", observation.dnssec_ds_digests),
        ("dnssec_nsec3_hash_not_accepted", "nsec3_hashes", "accepted_nsec3_hashes", observation.dnssec_nsec3_hashes),
    ):
        if list_name not in rules:
            continue
        rejected = [name for name in (rule_files.dnssec_name(table, n) for n in numbers) if name not in rules[list_name]]
        if rejected:
            fail(f"{engine.cite(key)}: {', '.join(rejected)}")


def _judge_ech(
    observation: DomainObservation, engine: RuleEngine, fail: Callable[[str], None], findings: list[str],
) -> None:
    """The ECH configs against domain.ech at the target's level (NCS2-3-7-2-1).

    A client may use any config the site publishes and any of its suites, so every KEM, KDF
    and AEAD on offer must be on the profile's list. Each table the profile has is one finding,
    naming what is not on it.

    Where the profile has `post_quantum_required`, configs whose KEMs are all classical are a
    failure (true) or a note (false), the way a TLS server with no post-quantum group is
    classical only. A client that has a post-quantum KEM picks that config, so one post-quantum
    KEM on offer is enough. A KEM the registry does not name is not known to be classical, so
    then nothing is said.
    """
    rules = (engine.rules.get("domain") or {}).get("ech") or {}
    offered = {
        "kems": [config.kem for config in observation.ech_configs],
        "kdfs": [kdf for config in observation.ech_configs for kdf, _ in config.suites],
        "aeads": [aead for config in observation.ech_configs for _, aead in config.suites],
    }
    for key, table in (("hpke_kem_not_accepted", "kems"), ("hpke_kdf_not_accepted", "kdfs"),
                       ("hpke_aead_not_accepted", "aeads")):
        accepted = rules.get(f"accepted_{table}")
        if accepted is None:
            continue
        names = dict.fromkeys(rule_files.hpke_name(table, number) for number in offered[table])
        rejected = [name for name in names if name not in accepted]
        if rejected:
            fail(f"{engine.cite(key)}: {', '.join(rejected)}")

    required = rules.get("post_quantum_required")
    kems = [config.kem for config in observation.ech_configs]
    if required is None or not kems or not all(rule_files.hpke_known("kems", kem) for kem in kems):
        return
    kem_names = list(dict.fromkeys(rule_files.hpke_name("kems", kem) for kem in kems))
    if any(rule_files.is_post_quantum(name) for name in kem_names):
        return
    if required:
        fail(f"{engine.cite('hpke_kem_classical_only')}: {', '.join(kem_names)}")
    else:
        findings.append(f"{engine.cite('hpke_kem_classical_only', 'informational')}: {', '.join(kem_names)}")


def _ech_observations(observation: DomainObservation) -> dict[str, Any]:
    """What the row's observations say of ECH: each KEM, each KDF and AEAD pair, and the
    public names. Nothing when it was not observed."""
    if "ech" not in observation.observed:
        return {}
    configs = observation.ech_configs
    return {
        "ech_kems": list(dict.fromkeys(rule_files.hpke_name("kems", config.kem) for config in configs)),
        "ech_suites": list(dict.fromkeys(
            f"{rule_files.hpke_name('kdfs', kdf)} with {rule_files.hpke_name('aeads', aead)}"
            for config in configs for kdf, aead in config.suites
        )),
        "ech_public_names": list(dict.fromkeys(config.public_name for config in configs)),
    }


def _dnssec_observations(observation: DomainObservation) -> dict[str, Any]:
    """What the row's observations say of DNSSEC. Nothing when it was not observed."""
    if observation.dnssec is None:
        return {}
    return {
        "dnssec": rule_files.dnssec_state_words(observation.dnssec),
        "dnssec_zone": observation.dnssec_zone,
        "dnssec_algorithms": [rule_files.dnssec_name("algorithms", n) for n in observation.dnssec_algorithms],
        "dnssec_ds_digests": [rule_files.dnssec_name("ds_digests", n) for n in observation.dnssec_ds_digests],
        "dnssec_nsec3_hashes": [rule_files.dnssec_name("nsec3_hashes", n) for n in observation.dnssec_nsec3_hashes],
    }


def _not_testable(errors: list[str], no_pq_probe: bool) -> str | None:
    if any(error.startswith("service_unavailable:") for error in errors):
        return "service_unavailable"
    if any(error.startswith("unsupported_protocol:") for error in errors):
        return "unsupported_protocol"
    if any("gaierror" in error for error in errors):
        return "dns_failure"
    if any("during TCP connect" in error for error in errors):
        return "tcp_connect_timeout"
    if any(error.startswith("timed out") for error in errors):
        return "timeout"
    # Written by the collector after a second close: the reason itself, not a guess.
    if any(error.startswith(f"{CLOSED_DURING_HANDSHAKE}:") for error in errors):
        return CLOSED_DURING_HANDSHAKE
    # The far end, or something in between, cut the connection. Nothing about the endpoint
    # was learned, so this is a reason it could not be tested and not a result. Public test
    # servers do it under load, and so do rate limiters. Windows can call the same cut an abort.
    if any(error.startswith(("ConnectionResetError", "ConnectionAbortedError")) for error in errors):
        return "connection_reset"
    return "no_pq_probe" if no_pq_probe else None


Probe = Callable[[Target, ProbeContext], Awaitable[HostFinding]]

PROBES: dict[str, Probe] = {
    "tls": probe_tls,
    "ssh": probe_ssh_target,
    "ipsec": probe_ipsec,
    "ikev2": probe_ipsec,
    "domain": probe_domain_target,
}


def probe_for(protocol: str | None) -> Probe:
    """Resolve a protocol name to its probe. STARTTLS variants are TLS with a prelude."""
    name = (protocol or "tls").split(":", 1)[0].lower()
    if name == "starttls":
        return PROBES["tls"]
    return PROBES.get(name, PROBES["tls"])

# Bytes a server sends unprompted, mapped to the protocol they identify. A TLS server never
# speaks first, so anything that arrives before we send a byte tells us we guessed wrong.
BANNER_SIGNATURES = (
    (b"SSH-", "ssh"),
    (b"220 ", "starttls:smtp"),
    (b"220-", "starttls:smtp"),
    (b"* OK", "starttls:imap"),
    (b"+OK", "starttls:pop3"),
)

# Errors that mean "this port is not speaking TLS", as opposed to "TLS here is broken".
WRONG_PROTOCOL_SIGNALS = (
    "wrong_version_number",
    "wrong version number",
    "unknown_protocol",
    "record layer failure",
    "packet length too long",
)


async def sniff_protocol(target: Target, timeout: float) -> str | None:
    """Read the greeting a server sends on connect and name the protocol it belongs to.

    The close is outside the time limit, so a slow one does not lose a greeting that was read."""
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(target.hostname, target.port)
            greeting = await reader.read(64)
    except (TimeoutError, OSError):
        return None
    finally:
        await close_quietly(writer)
    for signature, protocol in BANNER_SIGNATURES:
        if greeting.startswith(signature):
            return protocol
    return None


async def run_probe(target: Target, context: ProbeContext) -> HostFinding:
    """Probe one target within a single overall time budget."""
    budget = context.timeout * max(context.host_budget_multiplier, 1.0)
    token = _HOST_ENDS.set(asyncio.get_running_loop().time() + budget)
    try:
        async with asyncio.timeout(budget):
            return await _run_probe(target, context)
    except TimeoutError:
        return HostFinding(
            target=target,
            service=cast(Any, _service_of(target)),
            not_testable_reason="timeout",
            handshake_errors=[f"exceeded the {budget:.0f}s budget for this host"],
        )
    finally:
        _HOST_ENDS.reset(token)


def _service_of(target: Target) -> str:
    """The probe family a target belongs to, defaulting to TLS."""
    name = (target.protocol or "tls").split(":", 1)[0].lower()
    return name if name in PROBES else "tls"


async def _run_probe(target: Target, context: ProbeContext) -> HostFinding:
    """Probe a target, retrying under a different protocol if the port is not what we assumed.

    Port numbers are a guess, not a contract: ssh.github.com listens for SSH on 443 and a
    TLS probe there fails with a record-layer error that tells the operator nothing. Rather
    than making people annotate every non-standard port, we listen for the server's greeting
    and probe again with the protocol it names.
    """
    finding = await probe_for(target.protocol)(target, context)
    declared = (target.protocol or "tls").split(":", 1)[0].lower()
    if declared != "tls" or finding.negotiated_group not in (None, "unknown", ""):
        return finding
    blob = " ".join(finding.handshake_errors).lower()
    if not any(signal in blob for signal in WRONG_PROTOCOL_SIGNALS):
        return finding
    detected = await sniff_protocol(target, context.timeout)
    if not detected or detected.split(":", 1)[0].lower() == "tls":
        # We know this port is not speaking TLS but could not learn what it is speaking -
        # usually the server throttled the second connection. Reporting the failed TLS
        # finding as-is would state a verdict about a protocol that was never measured, so
        # say plainly that detection did not complete.
        if not finding.not_testable_reason:
            finding.not_testable_reason = "protocol_undetermined"
        return finding
    retried = target.model_copy(update={"protocol": detected})
    result = await probe_for(detected)(retried, context)
    # An informational note, not a failure: the Issues table is for things the operator has
    # to act on, and "we worked out what this port really is" is not one of them.
    result.observations["auto_detected_protocol"] = detected
    return result
