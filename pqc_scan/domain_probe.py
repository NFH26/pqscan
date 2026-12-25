"""Domain-level email and web transport controls.

These controls are not about a cryptographic handshake, so they need a different kind of
evidence: DNS records and one HTTPS response header. They are in scope because the ISM
places them there, and because they are the cheapest genuinely unauthenticated evidence
available - an organisation that has not published SPF, DMARC or MTA-STS has an email
transport gap no TLS scan of its mail server would reveal.

    ISM-1589  MTA-STS is enabled                          -> _mta-sts TXT + policy file
    ISM-0574  SPF specifies authorised email servers       -> domain TXT, v=spf1
    ISM-1183  A hard fail SPF record is used               -> the SPF record ends in -all
    ISM-0861  DKIM signing is enabled                      -> <selector>._domainkey TXT
    ISM-1540  DMARC rejects emails that fail checks        -> _dmarc TXT, p=reject
    ISM-1424  HSTS is specified in response headers        -> Strict-Transport-Security
    ISM-2231  The zone is signed using DNSSEC              -> DS at the parent, signed DNSKEY
    (NCS-2)   HPKE in an ECH config (NCS2-3-7-2-1)         -> the HTTPS record's ech parameter

DNSSEC is read, not validated: a zone with a DS record at its parent and a signed DNSKEY set is
reported as "signed (signatures not verified by PQScan)". Many resolvers drop DNSSEC records
unless asked, so every DNSSEC query sets the DO bit, and the resolver is first asked for the
root zone's keys. One that does not return them cannot show whether any zone is signed, and the
row says so rather than calling a signed zone unsigned.

The DNS resolver here is deliberately minimal and hand-rolled, for the same reason the TLS
and IKE probes are: it keeps the install to `pip install pqscan` with no system packages,
and TXT lookups need none of what a full resolver library provides.
"""
from __future__ import annotations

import asyncio
import os
import re
import ssl
import struct
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from pqc_scan import dns_client
from pqc_scan import profile as rule_files
from pqc_scan.dns_client import NOERROR, NXDOMAIN, SERVFAIL, TYPES
from pqc_scan.ech import ECH_PARAM, EchConfig, ech_configs, svc_params
from pqc_scan.netutil import close_quietly, handshake_limit

# Selectors to try for DKIM. There is no way to enumerate them - a DKIM record lives at
# <selector>._domainkey.<domain> and the selector is only visible in a signed message header -
# so a miss means "not found with these selectors", never "DKIM is absent". The report says so.
DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "s1", "s2", "k1", "mail",
    "dkim", "smtp", "mandrill", "zoho", "protonmail", "fm1",
)


@dataclass
class DomainObservation:
    domain: str = ""
    spf: str | None = None
    spf_hard_fail: bool = False
    dmarc: str | None = None
    dmarc_policy: str | None = None
    dkim_selector: str | None = None
    mta_sts_dns: bool = False
    mta_sts_policy_mode: str | None = None
    hsts: str | None = None
    hsts_max_age: int | None = None
    errors: list[str] = field(default_factory=list)
    not_testable_reason: str | None = None
    # Which observations actually completed. Absence of evidence is not evidence of absence:
    # a timeout on _dmarc must never be reported as "this domain publishes no DMARC", because
    # that goes into a compliance report as a breach the operator did not commit.
    observed: set[str] = field(default_factory=set)
    # DNSSEC, once observed: "signed" or "unsigned", the zone the name is in, and the numbers
    # the zone publishes: the algorithm of each DNSKEY, the digest type of each DS record at
    # the parent, and the hash of its NSEC3 chain (none when it uses NSEC). Reports name the
    # numbers from common.yaml (dnssec_names).
    dnssec: str | None = None
    dnssec_zone: str | None = None
    dnssec_algorithms: list[int] = field(default_factory=list)
    dnssec_ds_digests: list[int] = field(default_factory=list)
    dnssec_nsec3_hashes: list[int] = field(default_factory=list)
    # Why DNSSEC was not observed, when it was wanted.
    dnssec_not_observed: str | None = None
    # Why no DNS check was observed at all: no resolver to ask (common.yaml, no_system_resolver).
    dns_not_observed: str | None = None
    # ECH: the configs read from the HTTPS record, the versions of those PQScan cannot read,
    # and why ECH was not observed, when it was wanted.
    ech_configs: list[EchConfig] = field(default_factory=list)
    ech_versions_skipped: list[int] = field(default_factory=list)
    ech_not_observed: str | None = None


_encode_name = dns_client.encode_name


def _skip_name(data: bytes, position: int) -> int:
    """Step over a DNS name, which may end in a compression pointer."""
    while position < len(data):
        length = data[position]
        if length == 0:
            return position + 1
        if length & 0xC0 == 0xC0:           # pointer: two bytes, and the name ends here
            return position + 2
        position += 1 + length
    raise ValueError("truncated_name")


def _parse_txt(data: bytes, expected_id: int) -> list[str]:
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != expected_id:
        raise ValueError("dns_id_mismatch")
    flags, questions, answers = struct.unpack(">HHH", data[2:8])
    if not flags & 0x8000:              # QR: this is a query, not an answer to ours
        raise ValueError("dns_not_a_response")
    if flags & 0x000F not in (0, 3):        # NOERROR or NXDOMAIN; anything else is a failure
        raise ValueError(f"dns_rcode_{flags & 0x000F}")
    position = 12
    for _ in range(questions):
        position = _skip_name(data, position) + 4
    records: list[str] = []
    for _ in range(answers):
        position = _skip_name(data, position)
        if position + 10 > len(data):
            break
        record_type, _, _, length = struct.unpack(">HHIH", data[position:position + 10])
        position += 10
        body = data[position:position + length]
        position += length
        if record_type != 16:               # TXT
            continue
        # A TXT record is one or more length-prefixed strings that concatenate.
        chunks, offset = [], 0
        while offset < len(body):
            size = body[offset]
            chunks.append(body[offset + 1:offset + 1 + size])
            offset += 1 + size
        records.append(b"".join(chunks).decode("utf-8", "replace"))
    return records


async def resolve_txt(name: str, timeout: float = 5.0, server: str | None = None) -> list[str]:
    """One TXT lookup, UDP with a TCP retry when the answer is truncated."""
    resolver = server or _system_resolver()
    if resolver is None:
        raise OSError(rule_files.no_system_resolver())
    query_id = int.from_bytes(os.urandom(2), "big")
    query = dns_client.build_query(query_id, name, TYPES["TXT"])
    return _parse_txt(await dns_client.exchange(query, resolver, timeout), query_id)


_system_resolver = dns_client.system_resolver


# --- DNSSEC ----------------------------------------------------------------------------------

# The ways one DNS lookup can legitimately fail. Anything else is a bug and is not caught.
_LOOKUP_ERRORS = (TimeoutError, OSError, asyncio.IncompleteReadError, ValueError, struct.error)


async def resolver_check(name: str, server: str, timeout: float) -> bool | None:
    """Does the resolver return the records of this check (common.yaml, resolver_checks)?

    True or False from its answer. None when it gave no usable answer at all, so nothing is
    known about it: that is a lookup that failed, not a resolver that hides records.
    """
    check = rule_files.resolver_checks()[name]
    rtype = TYPES[check["type"]]
    try:
        answer = await dns_client.query(check["name"], rtype, server, timeout, dnssec_ok=True)
    except _LOOKUP_ERRORS:
        return None
    if answer.rcode != NOERROR:
        return None
    owner = str(check["name"]).lower().rstrip(".")
    return bool(answer.of(rtype, owner)) and (not check.get("signed") or answer.signed(rtype, owner))


async def cached_resolver_check(
    name: str, server: str, timeout: float, cache: dict[Any, Any] | None,
) -> bool | None:
    """resolver_check, asked once per resolver in a run however many domains need it."""
    if cache is None:
        return await resolver_check(name, server, timeout)
    task = cache.get((name, server))
    if task is None:
        task = cache[(name, server)] = asyncio.ensure_future(resolver_check(name, server, timeout))
    return await asyncio.shield(task)


def _parent_says_no_ds(answer: dns_client.Answer, zone: str) -> bool:
    """Did the parent itself answer that the zone has no DS record?

    A DS record lives in the parent zone, so a "no such record" answer comes with the parent's
    SOA in the authority section. Anything else (no SOA, or one of the zone itself) is not the
    parent's word, and a missing DS is then not observed.
    """
    if answer.rcode != NOERROR or answer.of(TYPES["DS"], zone):
        return False
    return any(
        record.rtype == TYPES["SOA"] and record.owner != zone
        and (record.owner == "" or zone.endswith("." + record.owner))
        for record in answer.authority
    )


def _zone_of(answer: dns_client.Answer, name: str) -> str | None:
    """The zone a name is in: the owner of the SOA record in the answer or in the authority
    section. An SOA for some other zone means the name is an alias into it, and the zone that
    holds the alias is not known; then None."""
    for record in answer.of(TYPES["SOA"]) + [r for r in answer.authority if r.rtype == TYPES["SOA"]]:
        owner = record.owner
        if owner == "" or name == owner or name.endswith("." + owner):
            return owner
        return None
    return None


async def observe_dnssec(
    observation: DomainObservation, domain: str, server: str, timeout: float, resolver_ok: bool | None,
) -> str | None:
    """Read whether the domain's zone is signed, and with what. Fills the dnssec fields, and
    returns the error of a lookup that failed, for the caller to record.

    Signed: a DS record at the parent and a DNSKEY set that comes with its signature. A signed
    DNSKEY set and no DS: "not_linked", signed but not linked from the parent, which no resolver
    can validate. No DS and no DNSKEY: unsigned. "No DS" counts only when the parent itself
    answered so (its SOA in the authority section, DO set); otherwise it is not observed. A DS
    with no signed DNSKEY, and a SERVFAIL, are not observed too: the first is a broken zone, the
    second what a validating resolver returns for one, and neither says the zone is unsigned.
    """
    def not_observed(why: str, error: str | None = None) -> str | None:
        observation.dnssec_not_observed = why
        return error

    if resolver_ok is None:
        return not_observed("DNS lookup failed")
    if not resolver_ok:
        return not_observed(str(rule_files.resolver_checks()["dnssec_records"]["says"]))
    name = domain.lower().rstrip(".")
    try:
        soa = await dns_client.query(name, TYPES["SOA"], server, timeout, dnssec_ok=True)
        if soa.rcode == SERVFAIL:
            return not_observed("the resolver returned SERVFAIL")
        zone = _zone_of(soa, name)
        if zone is None:
            return not_observed("no zone found for the name")
        ds, keys, nsec3 = await asyncio.gather(
            dns_client.query(zone, TYPES["DS"], server, timeout, dnssec_ok=True),
            dns_client.query(zone, TYPES["DNSKEY"], server, timeout, dnssec_ok=True),
            dns_client.query(zone, TYPES["NSEC3PARAM"], server, timeout, dnssec_ok=True),
        )
    except _LOOKUP_ERRORS as error:
        return not_observed("DNS lookup failed", f"DNS {name} DNSSEC: {type(error).__name__}: {error}")
    if any(answer.rcode == SERVFAIL for answer in (ds, keys, nsec3)):
        return not_observed("the resolver returned SERVFAIL")
    if any(answer.rcode not in (NOERROR, NXDOMAIN) for answer in (ds, keys, nsec3)):
        return not_observed("DNS lookup failed")

    delegation = [record.data for record in ds.of(TYPES["DS"], zone) if len(record.data) >= 4]
    dnskeys = [record.data for record in keys.of(TYPES["DNSKEY"], zone) if len(record.data) >= 4]
    signed_keys = bool(dnskeys) and keys.signed(TYPES["DNSKEY"], zone)
    if delegation and not signed_keys:
        return not_observed("the parent has a DS record and the zone returned no signed DNSKEY")
    if not delegation and not _parent_says_no_ds(ds, zone):
        return not_observed("the parent did not answer for the DS record")
    observation.dnssec_zone = zone or "."
    observation.observed.add("dnssec")
    if not signed_keys:
        observation.dnssec = "unsigned"
        return None
    observation.dnssec = "signed" if delegation else "not_linked"
    observation.dnssec_algorithms = sorted({key[3] for key in dnskeys})
    observation.dnssec_ds_digests = sorted({record[3] for record in delegation})
    observation.dnssec_nsec3_hashes = sorted(
        {record.data[0] for record in nsec3.of(TYPES["NSEC3PARAM"], zone) if record.data}
    )
    return None


async def observe_ech(
    observation: DomainObservation, domain: str, server: str, timeout: float,
    resolver_returns: Callable[[], Awaitable[bool | None]],
) -> str | None:
    """Read the ECH configs the domain publishes in its HTTPS record (RFC 9460, RFC 9849).

    Fills the ech fields and returns the error of a lookup that failed. A domain with no ECH
    config is not observed: it may not offer ECH, or the resolver may hide HTTPS records, and
    `resolver_returns` (asked only then) says which, for the line.
    """
    def not_observed(why: str, error: str | None = None) -> str | None:
        observation.ech_not_observed = why
        return error

    name = domain.lower().rstrip(".")
    try:
        answer = await dns_client.query(name, TYPES["HTTPS"], server, timeout)
    except _LOOKUP_ERRORS as error:
        return not_observed("DNS lookup failed", f"DNS {name} HTTPS: {type(error).__name__}: {error}")
    if answer.rcode == SERVFAIL:
        return not_observed("the resolver returned SERVFAIL")
    if answer.rcode not in (NOERROR, NXDOMAIN):
        return not_observed("DNS lookup failed")
    try:
        lists = [params[ECH_PARAM] for params in (svc_params(r.data) for r in answer.of(TYPES["HTTPS"]))
                 if ECH_PARAM in params]
        for config_list in lists:
            read, skipped = ech_configs(config_list)
            observation.ech_configs += read
            observation.ech_versions_skipped += skipped
    except ValueError:
        observation.ech_configs, observation.ech_versions_skipped = [], []
        return not_observed("the ECH config could not be read")
    if observation.ech_configs:
        observation.observed.add("ech")
        return None
    if observation.ech_versions_skipped:
        versions = ", ".join(f"0x{version:04X}" for version in sorted(set(observation.ech_versions_skipped)))
        return not_observed(f"ECH config version {versions} is not one PQScan reads")
    # An HTTPS record without ECH answers the question the resolver check asks.
    if not answer.of(TYPES["HTTPS"]) and await resolver_returns() is False:
        return not_observed(str(rule_files.resolver_checks()["https_records"]["says"]))
    return not_observed("no ECH config published")


async def _read_http_response(reader: asyncio.StreamReader, limit: int = 65536) -> bytes:
    """Read until the headers are complete.

    `reader.read(n)` returns as soon as any bytes are available - often just the first
    segment. Assuming one read holds the whole response meant a site whose
    Strict-Transport-Security header landed past the first chunk was reported as having no
    HSTS at all, which is a false ISM-1424 finding in someone's compliance report.
    """
    buffer = b""
    while len(buffer) < limit:
        chunk = await reader.read(4096)
        if not chunk:
            break
        buffer += chunk
        if b"\r\n\r\n" in buffer:
            break
    return buffer


async def _fetch_mta_sts_policy(domain: str, timeout: float) -> tuple[str | None, bool]:
    """Read the MTA-STS policy file and return (mode, fetched).

    `fetched` matters as much as the mode: a firewall, a TLS error or a 502 on
    mta-sts.<domain> is not the same as a domain that has not published a policy, and only
    one of those is a control breach.
    """
    context = ssl.create_default_context()
    host = f"mta-sts.{domain}"
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(
                host, 443, ssl=context, ssl_handshake_timeout=handshake_limit(timeout))
            try:
                writer.write(
                    b"GET /.well-known/mta-sts.txt HTTP/1.1\r\n"
                    + f"Host: {host}\r\n".encode()
                    + b"User-Agent: pqscan\r\nConnection: close\r\n\r\n"
                )
                await writer.drain()
                body = await _read_http_response(reader)
            finally:
                await close_quietly(writer)
    except (TimeoutError, OSError, ssl.SSLError, asyncio.IncompleteReadError, ValueError):
        return None, False
    status = body.split(b"\r\n", 1)[0]
    if b" 200" not in status:
        # RFC 8461 requires the policy be served with a 200. A 404 page that happens to
        # contain the word "mode:" is not a policy.
        return None, True
    _, _, document = body.partition(b"\r\n\r\n")
    match = re.search(rb"^\s*mode\s*:\s*(\w+)", document, re.I | re.M)
    return (match.group(1).decode() if match else None), True


async def _fetch_hsts(domain: str, timeout: float) -> tuple[str | None, int | None, bool]:
    """Read the Strict-Transport-Security response header (ISM-1424).

    The third value says whether the fetch succeeded at all, so an unreachable site is not
    reported as a site that omits the header.
    """
    context = ssl.create_default_context()
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(
                domain, 443, ssl=context, ssl_handshake_timeout=handshake_limit(timeout))
            try:
                # GET with a one-byte Range rather than HEAD: some servers answer HEAD
                # with a bare 405 that carries none of the security headers, which would
                # read as "no HSTS" on a site that sets it.
                writer.write(
                    b"GET / HTTP/1.1\r\n" + f"Host: {domain}\r\n".encode()
                    + b"Range: bytes=0-0\r\nUser-Agent: pqscan\r\nConnection: close\r\n\r\n"
                )
                await writer.drain()
                head = await _read_http_response(reader)
            finally:
                await close_quietly(writer)
    except (TimeoutError, OSError, ssl.SSLError, asyncio.IncompleteReadError, ValueError):
        return None, None, False
    match = re.search(rb"strict-transport-security:\s*([^\r\n]+)", head, re.I)
    if not match:
        return None, None, True
    value = match.group(1).decode("utf-8", "replace").strip()
    age = re.search(r"max-age\s*=\s*(\d+)", value, re.I)
    return value, (int(age.group(1)) if age else None), True


# The domain checks a profile can switch on. Each one costs its own lookups.
DOMAIN_CHECKS = ("spf", "dmarc", "dkim", "mta_sts", "hsts", "dnssec", "ech")
# The ones that are DNS lookups, and so need a resolver.
DNS_CHECKS = frozenset({"spf", "dmarc", "dkim", "mta_sts", "dnssec", "ech"})


async def probe_domain(
    domain: str, timeout: float = 5.0, wanted: set[str] | None = None,
    server: str | None = None, resolver_checks: dict[Any, Any] | None = None,
) -> DomainObservation:
    """Look up the domain controls in `wanted` (all of them when it is None).

    A check that is not wanted is not looked up: no query is sent for it and the observation
    says nothing about it. `server` is the resolver to ask (the system's when None), and
    `resolver_checks` keeps what a resolver was found to return across one run.
    """
    wanted = set(DOMAIN_CHECKS) if wanted is None else set(wanted)
    observation = DomainObservation(domain=domain)
    # The DNS checks need a resolver. With none named and none found there is nothing to ask:
    # each reads "not observed" and points at --resolver, and no query goes anywhere else.
    resolver = server or _system_resolver()
    asked = set(wanted)
    if resolver is None and wanted & DNS_CHECKS:
        observation.dns_not_observed = rule_files.no_system_resolver()
        observation.errors.append(observation.dns_not_observed)
        asked -= DNS_CHECKS

    async def txt(name: str, label: str | None = None) -> list[str]:
        """Resolve, recording whether the lookup itself succeeded.

        A failed lookup and an empty answer are different facts. Conflating them turned a
        DNS timeout into "this domain publishes no DMARC", which lands in a compliance
        report as a breach the operator never committed.
        """
        try:
            records = await resolve_txt(name, timeout, resolver)
        except (TimeoutError, OSError, asyncio.IncompleteReadError, ValueError, struct.error) as error:
            # Only the ways a lookup can legitimately fail. A bare `except Exception` here
            # swallowed a NameError from a missing import and reported it as "DNS lookup
            # failed" - the tool looked like it was working and was not.
            observation.errors.append(f"DNS {name}: {type(error).__name__}: {error}")
            return []
        if label:
            observation.observed.add(label)
        return records

    async def nothing() -> list[str]:
        return []

    root, dmarc, mta_sts = await asyncio.gather(
        txt(domain, "spf") if "spf" in asked else nothing(),
        txt(f"_dmarc.{domain}", "dmarc") if "dmarc" in asked else nothing(),
        txt(f"_mta-sts.{domain}", "mta_sts") if "mta_sts" in asked else nothing(),
    )

    for record in root:
        if record.lower().startswith("v=spf1"):
            observation.spf = record
            # ISM-1183 wants a hard fail. "-all" rejects; "~all" only soft-fails and "?all"
            # does nothing, so neither satisfies the control.
            observation.spf_hard_fail = record.replace(" ", "").endswith("-all")
            break

    for record in dmarc:
        if record.lower().startswith("v=dmarc1"):
            observation.dmarc = record
            policy = re.search(r"\bp\s*=\s*(\w+)", record, re.I)
            observation.dmarc_policy = policy.group(1).lower() if policy else None
            break

    observation.mta_sts_dns = any(r.lower().startswith("v=stsv1") for r in mta_sts)
    if observation.mta_sts_dns:
        mode, fetched = await _fetch_mta_sts_policy(domain, timeout)
        observation.mta_sts_policy_mode = mode
        if not fetched:
            observation.observed.discard("mta_sts")
            observation.errors.append(f"could not fetch https://mta-sts.{domain}/.well-known/mta-sts.txt")

    for selector in DKIM_SELECTORS if "dkim" in asked else ():
        records = await txt(f"{selector}._domainkey.{domain}")
        if any("p=" in record for record in records):
            observation.dkim_selector = selector
            break

    late_errors: list[str] = []
    if "dnssec" in asked and resolver is not None:
        resolver_ok = await cached_resolver_check("dnssec_records", resolver, timeout, resolver_checks)
        error = await observe_dnssec(observation, domain, resolver, timeout, resolver_ok)
        late_errors += [error] if error else []
    elif "dnssec" in wanted:
        observation.dnssec_not_observed = observation.dns_not_observed

    if "ech" in asked and resolver is not None:
        async def https_records() -> bool | None:
            assert resolver is not None
            return await cached_resolver_check("https_records", resolver, timeout, resolver_checks)

        error = await observe_ech(observation, domain, resolver, timeout, https_records)
        late_errors += [error] if error else []
    elif "ech" in wanted:
        observation.ech_not_observed = observation.dns_not_observed

    if "hsts" in wanted:
        hsts, max_age, fetched = await _fetch_hsts(domain, timeout)
        observation.hsts, observation.hsts_max_age = hsts, max_age
        if fetched:
            observation.observed.add("hsts")
        else:
            observation.errors.append(f"could not fetch https://{domain}/ to read security headers")

    # Not measured, as opposed to measured and clean. With the SPF or DMARC lookup in play,
    # the old rule stands: if neither answered and something failed, the domain could not be
    # read. Without them there is no DNS answer to go by, so the test is whether anything at
    # all was observed. Either way an unread domain must never look like a clean one. A failed
    # DNSSEC or ECH lookup does not decide the first test: its own row line says it was not observed.
    # With no resolver at all the reason says so.
    if wanted & {"spf", "dmarc"}:
        if not root and not dmarc and observation.errors:
            observation.not_testable_reason = "no_resolver" if observation.dns_not_observed else "dns_failure"
        observation.errors += late_errors
    else:
        observation.errors += late_errors
        if observation.errors and not observation.observed:
            observation.not_testable_reason = "no_resolver" if observation.dns_not_observed else "site_unreachable"
    return observation
