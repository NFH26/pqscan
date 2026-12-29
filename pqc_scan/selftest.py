"""End-to-end check of the scanner against endpoints with a known answer.

The unit tests prove the parsers and the scoring behave; this proves the whole tool still
reaches real servers and reaches the right conclusion about them. Those fail in different
ways, so both are worth having: a unit test cannot catch a server that stopped answering, and
a live scan cannot tell you which line broke.

One rule shapes the design: a host that cannot be reached from this network is reported
UNREACHABLE, never FAIL. Outbound UDP 500 and port 21 are commonly filtered, and a corporate
proxy will break half of these. Calling that a scanner defect would train you to ignore the
output, which is the one thing a self-test must not do.

A case on the internet is tried once more when it ends UNREACHABLE, or when the connection was
refused or cut before anything was read: one at a time, and within a limit for the whole run. What the
second try reads is the verdict, right or wrong. Refused or cut both times is a FAIL. A wrong answer
that was read is final: it is never tried again, so a second try cannot hide it.

A case that needs records the resolver does not return (DNSSEC, for one) is LEFT OUT, and says
why. It was not run, so it is neither reached nor unreachable, and the release floor does not
count it. The resolver is asked once, before the cases, and `--resolver` names another.

A case with `local` is answered by a server the self-test starts on this machine, for what no
public test server shows reliably. It is judged like any other, and its result says it is local.
It reached nothing on the internet, so the release floor does not count it, and there is no network
in between to blame: a local server that does not answer is a FAIL, and is not tried again.
"""
from __future__ import annotations

import asyncio
import contextlib
import fnmatch
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from pqc_scan import dns_client, domain_probe
from pqc_scan import profile as rule_files
from pqc_scan.collectors import VALIDATION_FINDINGS
from pqc_scan.local_servers import HOST, KINDS, TRUSTED, LocalServers
from pqc_scan.models import HostFinding, Target
from pqc_scan.netutil import time_limit
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.scoring import Scorer

PASS, FAIL, UNREACHABLE, LEFT_OUT = "PASS", "FAIL", "UNREACHABLE", "LEFT OUT"

# Reasons that mean "the network in between refused", as opposed to "the scanner is wrong".
NETWORK_REASONS = {
    "timeout", "tcp_connect_timeout", "dns_failure", "site_unreachable", "no_ike_response",
    # No resolver on this machine: its configuration, not a wrong answer.
    "no_resolver",
    "ike_probe_failed", "unsupported_protocol", "spi_mismatch",
    # A public test server that rate-limits us is declining to serve, not failing a check.
    "service_unavailable",
    # The server closed the connection during the handshake, twice. Before 0.7.2 a close was
    # read as a reset, which was already counted here.
    "closed_during_handshake",
    # The connection was cut before anything was measured. 3des.badssl.com does this on
    # some runs and answers on the next; that is the server's load, not a wrong answer.
    "connection_reset",
    # The port is not TLS but the server would not answer a second connection to tell us
    # what it is. That is throttling, not a wrong answer.
    "protocol_undetermined",
}

# Reasons that mean "refused, or cut before an answer was complete". Twice, that is a FAIL: a host
# that never answers a scanner that works is a wrong host. Once, it is any busy server.
REFUSED_REASONS = {"connection_failed", "unparsable_response", "truncated_response"}


@dataclass
class CaseResult:
    name: str
    endpoint: str
    status: str
    detail: str = ""
    # Nothing was read, or one connection of the scan gave no answer. Worth one more try.
    try_again: bool = False


# The time for second tries, as multiples of the timeout: one case, and all of them together. A
# network that blocks everything would otherwise hold the run for minutes per case.
RETRY_CASE_TIMEOUTS = 4
RETRY_RUN_TIMEOUTS = 12


# How the endpoint of a case with a local server is written, before the kind of server.
LOCAL = "local server: "


def is_local(endpoint: str) -> bool:
    return endpoint.startswith(LOCAL)


def endpoint_of(case: dict[str, Any]) -> str:
    return f"{LOCAL}{case['local']}" if case.get("local") else f"{case['host']}:{case.get('port', 443)}"


def not_an_endpoint(case: dict[str, Any], allowed: set[tuple[str, int]]) -> str | None:
    """Why a self-test may not run this case, or None: it names neither a host of the shared list
    nor a server the self-test can start."""
    if case.get("local") is not None:
        if case["local"] not in KINDS:
            return f"there is no local server {case['local']!r}"
        if (case["host"], case.get("port")) != (HOST, 0):
            return f"a case with a local server has the host {HOST} and the port 0"
        return None
    where = f"{case['host']}:{case.get('port', 443)}"
    return None if (str(case["host"]).lower(), int(case.get("port", 443))) in allowed else where


# The one file that says which hosts PQScan contacts on its own. Every profile's cases must
# stay inside it, so adding a profile can never add a host nobody agreed to scan.
SHARED_HOSTS_FILE = "selftest.yaml"


def load_cases(profile_name: str | None = None, path: str | Path | None = None) -> list[dict[str, Any]]:
    """The live cases of one profile: the file it names in profile.files.selftest.

    What a correct scanner must conclude about a host depends on the standard, so each
    profile brings its own expectations. A profile that names no file has no live cases.
    `path` reads one file directly, for tests.
    """
    if path:
        return rule_files.read_checked(Path(path), "SELFTEST").get("cases", [])
    block = rule_files.profile_blocks().get(profile_name or rule_files.default_profile(), {})
    if not (block.get("files") or {}).get("selftest"):
        return []
    return rule_files.read_checked(rule_files.companion_path(block, "selftest"), "SELFTEST").get("cases", [])


def allowed_endpoints() -> set[tuple[str, int]]:
    """Every host and port a self-test may contact."""
    shared = rule_files.read_checked(rule_files.RULES_DIR / SHARED_HOSTS_FILE, "SELFTEST")
    return {
        (str(case["host"]).lower(), int(case["port"])) for case in shared.get("cases", []) if not case.get("local")
    }


def _findings(finding: HostFinding) -> list[str]:
    return [str(item) for item in (finding.rule_findings + finding.validation_failures)]


def _depends_on_validation(expect: dict[str, Any]) -> bool:
    """Does this case need the connection that validates the certificate to have answered?

    It does when it expects a validation finding, or expects one to be absent: `expired`,
    `hostname_mismatch`, `strict_verify_error` and the like. Everything else a case can
    expect comes from the first connection: the service, the key exchange, the readiness
    state, the confidentiality score and the band. No expectation reads the authentication
    score today. One that does belongs here too, because that score counts validation
    failures.
    """
    return any(_is_verdict(needle) for needle in _needles(expect))


def _needles(expect: dict[str, Any]) -> list[str]:
    return [str(item) for key in ("findings", "absent") for item in expect.get(key, []) or []]


def _is_verdict(needle: str) -> bool:
    """Is this expected finding a verdict of certificate validation: `expired`,
    `self_signed`, `hostname_mismatch` and the like?"""
    return any(name in needle or needle in name for name in (*VALIDATION_FINDINGS, "strict_verify_error"))


def _nothing_read(finding: HostFinding) -> bool:
    """Was the connection refused or cut before the endpoint said anything a case can be judged on?
    A TLS row gives no reason for that. One field that was read makes the row an answer."""
    refused = finding.not_testable_reason in REFUSED_REASONS or (
        finding.service == "tls" and finding.not_testable_reason is None
    )
    return refused and finding.confidentiality_score is None and not (
        finding.tls_version or finding.max_supported_tls or finding.cipher_suite
        or finding.certificate_fingerprints or finding.validation_failures
        or finding.negotiated_group not in (None, "", "unknown")
    )


def _without_verdicts_nobody_gave(expect: dict[str, Any], observed: list[str]) -> dict[str, Any]:
    """This case's expectations without the certificate verdicts that are not on the row. One the
    case forbids and the row has is kept: the scan read it off the certificates themselves."""
    return expect | {
        "findings": [needle for needle in expect.get("findings") or [] if not _is_verdict(str(needle))],
        "absent": [
            needle for needle in expect.get("absent") or []
            if not _is_verdict(str(needle)) or any(str(needle) in item for item in observed)
        ],
    }


def _without_what_was_not_observed(expect: dict[str, Any], keys: tuple[str, ...],
                                   patterns: tuple[str, ...]) -> tuple[dict[str, Any], list[str]]:
    """This case's expectations without what a probe that got no answer decides, and what
    was taken out. Which those are is common.yaml's list for that probe (`selftest`): for the
    key exchange group, the post-quantum state, the group, the band, the confidentiality
    score and the key exchange findings; for a post-quantum group probe, the band and the
    capability finding. What the scan did read is kept and judged."""

    def decided_by_the_group(needle: Any) -> bool:
        return any(fnmatch.fnmatchcase(str(needle), pattern) for pattern in patterns)

    excused = [key for key in expect if key in keys] + [
        str(needle) for needle in _needles(expect) if decided_by_the_group(needle)
    ]
    kept = {key: value for key, value in expect.items() if key not in keys} | {
        key: [needle for needle in expect.get(key) or [] if not decided_by_the_group(needle)]
        for key in ("findings", "absent") if key in expect
    }
    return kept, excused


def check(case: dict[str, Any], finding: HostFinding) -> CaseResult:
    endpoint = endpoint_of(case)
    expect = case.get("expect", {}) or {}
    problems: list[str] = []

    if finding.not_testable_reason in NETWORK_REASONS:
        return CaseResult(
            case["name"], endpoint, UNREACHABLE,
            f"not reachable from here ({finding.not_testable_reason})", try_again=True,
        )

    observed = _findings(finding)
    not_seen: list[str] = []
    if finding.observations.get("certificate_validation_not_observed") and _depends_on_validation(expect):
        # The certificate was read and the connection that validates it gave no answer. The
        # scan says so on the row. For a case about validation that is a network failure
        # like any other: the case was not reached. Counting it would be judging a
        # certificate nobody validated, and that goes wrong both ways: a missing "expired"
        # would be a fault of the scanner, and a "no validation failure" would be a pass.
        # What the first connection read (key exchange, version, cipher, band) is judged as
        # always, so a wrong answer there is still wrong.
        expect = _without_verdicts_nobody_gave(expect, observed)
        not_seen.append("certificate validation")

    # The handshake answered and the probe that reads the key exchange group did not. What
    # the group decides cannot be judged: a case that expects it was not reached, and is tried
    # once more. What the handshake did read is judged as always, so a wrong TLS version or a
    # wrong certificate verdict on such a row is still wrong.
    unseen: list[str] = []
    for observation, (keys, patterns) in rule_files.selftest_excuses().items():
        if finding.observations.get(observation):
            expect, excused = _without_what_was_not_observed(expect, keys, patterns)
            unseen += excused
    if unseen:
        not_seen.append(
            "key exchange" if finding.observations.get("key_exchange_not_observed") else "post-quantum support"
        )

    if "service" in expect and finding.service != expect["service"]:
        problems.append(f"service {finding.service!r}, expected {expect['service']!r}")

    if "readiness" in expect and finding.pq_readiness != expect["readiness"]:
        problems.append(f"readiness {finding.pq_readiness!r}, expected {expect['readiness']!r}")

    if expect.get("measured") and finding.confidentiality_score is None:
        # The failure mode this tool exists to avoid: going quiet on the hosts that matter.
        problems.append("not measured (no confidentiality score)")

    for key in expect.get("observed", []) or []:
        if not finding.observations.get(key):
            problems.append(f"{key} not observed")

    if "group_contains" in expect:
        needle = str(expect["group_contains"]).lower()
        if needle not in (finding.negotiated_group or "").lower():
            problems.append(f"group {finding.negotiated_group!r} does not contain {needle!r}")

    for needle in expect.get("findings", []) or []:
        if not any(needle in item for item in observed):
            problems.append(f"missing finding {needle!r}")
    for needle in expect.get("absent", []) or []:
        if any(needle in item for item in observed):
            problems.append(f"unexpected finding {needle!r}")

    # A missing score or band must never satisfy a bound: None is "not measured", and an
    # unmeasured endpoint passing a check is the failure mode this whole file guards against.
    score = finding.confidentiality_score
    if "min_confidentiality" in expect and (
        score is None or score < expect["min_confidentiality"]
    ):
        problems.append(
            f"confidentiality {score}, expected at least {expect['min_confidentiality']}"
        )
    band = finding.readiness_band
    if "max_band" in expect and (band is None or band > expect["max_band"]):
        problems.append(f"band {band}, expected at most {expect['max_band']}")
    if "min_band" in expect and (band is None or band < expect["min_band"]):
        problems.append(f"band {band}, expected at least {expect['min_band']}")

    if problems:
        return CaseResult(case["name"], endpoint, FAIL, "; ".join(problems), try_again=_nothing_read(finding))
    if not_seen:
        return CaseResult(
            case["name"], endpoint, UNREACHABLE,
            f"not reachable from here ({' and '.join(not_seen)} not observed)", try_again=True,
        )
    return CaseResult(case["name"], endpoint, PASS)


async def resolver_returns(
    needed: set[str], resolver: str | None, timeout: float, cache: dict[Any, Any],
) -> dict[str, bool | None]:
    """For each kind of record the cases need, whether the resolver returns it. Asked once,
    before the cases, and kept in `cache` so the domain probes do not ask again."""
    server = resolver or dns_client.system_resolver()
    if server is None:
        return dict.fromkeys(needed)
    return {
        need: await domain_probe.cached_resolver_check(need, server, timeout, cache)
        for need in sorted(needed)
    }


def unreachable_lines(results: list[CaseResult]) -> list[str]:
    """Each case that was not reached, by its full name, with its endpoint and why."""
    return [f"{item.name} ({item.endpoint}): {item.detail}" for item in results if item.status == UNREACHABLE]


def left_out_line(results: list[CaseResult]) -> str | None:
    """The line the self-test prints when cases were left out, or None."""
    left = [result for result in results if result.status == LEFT_OUT]
    if not left:
        return None
    reasons = sorted({result.detail for result in left})
    return (
        f"{len(left)} case(s) not run. {' '.join(f'{reason}.' for reason in reasons)} They count "
        "neither as reached nor as unreachable; --resolver IP asks another resolver."
    )


async def run_cases_with_findings(
    cases: list[dict[str, Any]], timeout: float = 10.0, concurrency: int = 4,
    engine: RuleEngine | None = None, resolver: str | None = None,
) -> tuple[list[CaseResult], list[HostFinding], dict[str, Any]]:
    """Run the cases and hand back the findings as well as the verdicts.

    The findings are what make this a demonstration rather than a test log: they go through
    the same reporter the real command uses, so what you see is the actual product output for
    every protocol at once, and the verdicts below it say whether that output is correct.
    """
    engine = engine or RuleEngine()
    scorer = Scorer(engine)
    # A case outside the shared list is refused here as well as by the offline check: this
    # is the last point before a packet leaves.
    allowed = allowed_endpoints()
    outside = [why for case in cases if (why := not_an_endpoint(case, allowed))]
    if outside:
        raise rule_files.ProfileError(
            f"self-test cases name endpoints that are not in {SHARED_HOSTS_FILE}: {', '.join(outside)}"
        )
    context = ProbeContext(engine=engine, timeout=timeout, resolver=resolver)
    semaphore = asyncio.Semaphore(concurrency)
    host_locks: dict[str, asyncio.Lock] = {}
    findings: dict[int, HostFinding] = {}
    # Before the cases: does the resolver return what some of them need?
    server = resolver or dns_client.system_resolver()
    returns = await resolver_returns(
        {need for case in cases for need in case.get("needs") or []}, resolver, timeout, context.resolver_checks,
    )

    def not_run(case: dict[str, Any]) -> CaseResult | None:
        """A case that cannot be judged on this resolver, and why; None when it can."""
        endpoint = endpoint_of(case)
        for need in case.get("needs") or []:
            if returns.get(need) is False:
                left_out = rule_files.resolver_checks()[need]["left_out"]
                return CaseResult(case["name"], endpoint, LEFT_OUT, f"{left_out} (resolver {server})")
            if returns.get(need) is None:
                # The resolver did not answer at all, or there is none: like any other
                # endpoint the network in between does not let us reach.
                why = (f"resolver {server} did not answer" if server
                       else rule_files.no_system_resolver())
                return CaseResult(
                    case["name"], endpoint, UNREACHABLE, f"not reachable from here ({why})", try_again=bool(server),
                )
        return None

    async def one(index: int, case: dict[str, Any], patience: float | None = None) -> CaseResult:
        skipped = not_run(case)
        if skipped:
            return skipped
        kind = case.get("local")
        try:
            port = servers.port(kind) if kind else case.get("port", 443)
        except Exception as error:
            return CaseResult(case["name"], endpoint_of(case), FAIL, f"the server did not start ({type(error).__name__}: {error})")
        target = Target(
            hostname=case["host"],
            port=port,
            protocol=case.get("protocol"),
            criticality=case.get("criticality", "medium"),
            classification=case.get("level"),
            system_name=case.get("name", "reference endpoint"),
            data_lifetime_years=case.get("data_lifetime_years", 5),
            owner="Self-test",
        )
        attempt = context if patience is None else ProbeContext(
            engine=engine, timeout=patience, certificates=context.certificates,
            resolver=resolver, resolver_checks=context.resolver_checks,
        )
        domain = ".".join(case["host"].rsplit(".", 2)[-2:])
        lock = host_locks.setdefault(domain, asyncio.Lock())
        async with semaphore, lock:
            try:
                with servers.trusted(kind) if kind else contextlib.nullcontext():
                    finding = await run_probe(target, attempt)
            except Exception as error:
                return CaseResult(
                    case["name"], endpoint_of(case), FAIL,
                    f"probe raised {type(error).__name__}: {error}",
                )
        scorer.calculate_scores(finding, context.certificates, engine)
        scorer.assign_readiness_band(finding)
        scorer.list_validation_failures(finding)
        findings[index] = finding
        result = check(case, finding)
        if kind and result.status == UNREACHABLE:
            result = replace(result, status=FAIL, detail=f"the local server gave no usable answer: {result.detail}")
        # No network is in between, so a second try would only hide what is wrong here.
        return replace(result, try_again=False) if kind else result

    servers = LocalServers()
    try:
        with servers.closed_when_killed():
            # What trusts the CA of the run is scanned alone, before the others start.
            alone = {i: await one(i, c) for i, c in enumerate(cases) if c.get("local") in TRUSTED}
            rest = [i for i in range(len(cases)) if i not in alone]
            done = alone | dict(zip(rest, await asyncio.gather(*(one(i, cases[i]) for i in rest)), strict=True))
            results = [done[i] for i in range(len(cases))]
            clock = asyncio.get_running_loop().time
            retries_end = clock() + timeout * RETRY_RUN_TIMEOUTS
            asked_again = False
            # The cases that would FAIL go first, so that those a firewall drops in silence cannot
            # use up the time.
            again = [index for index, result in enumerate(results) if result.try_again]
            for index in sorted(again, key=lambda index: results[index].status != FAIL):
                result = results[index]
                first = findings.get(index)
                ran = False
                left = min(timeout * RETRY_CASE_TIMEOUTS, retries_end - clock())
                try:
                    async with time_limit(left):
                        await asyncio.sleep(1.0)
                        if server and not asked_again and None in returns.values():
                            # A resolver that gave no answer is asked once more, for every case.
                            asked_again = True
                            silent = {need for need, answer in returns.items() if answer is None}
                            for need in silent:
                                context.resolver_checks.pop((need, server), None)
                            returns.update(await resolver_returns(silent, resolver, timeout, context.resolver_checks))
                        ran = True
                        retry = await one(index, cases[index], patience=timeout * 2.5)
                    # Not reached, then refused once: that is no FAIL either.
                    stands = result.status == UNREACHABLE and retry.status == FAIL and retry.try_again
                    said = "nothing was read on the second try"
                except TimeoutError:
                    stands = True
                    said = "the second try ran out of time" if ran else "no time left for a second try"
                if stands:
                    # The first result, with the row it was read from.
                    if first is not None:
                        findings[index] = first
                    results[index] = replace(result, detail=f"{result.detail}; {said}")
                    continue
                if retry.status == PASS:
                    retry.detail = "passed on retry (first attempt hit a transient network failure)"
                results[index] = retry
    finally:
        servers.close()

    # Several cases deliberately share an endpoint - cloudflare.com is checked both for
    # hybrid key exchange and for raising no certificate error. Each keeps its own verdict,
    # but the scan report shows each endpoint once, the way a real scan would.
    ordered: list[HostFinding] = []
    seen: set[tuple[str, int, str]] = set()
    for index in sorted(findings):
        finding = findings[index]
        key = (finding.target.hostname, finding.target.port, finding.service)
        if key in seen:
            continue
        seen.add(key)
        ordered.append(finding)
    return results, ordered, context.certificates
