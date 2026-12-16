"""End-to-end check of the scanner against endpoints with a known answer.

The unit tests prove the parsers and the scoring behave; this proves the whole tool still
reaches real servers and reaches the right conclusion about them. Those fail in different
ways, so both are worth having: a unit test cannot catch a server that stopped answering, and
a live scan cannot tell you which line broke.

One rule shapes the design: a host that cannot be reached from this network is reported
UNREACHABLE, never FAIL. Outbound UDP 500 and port 21 are commonly filtered, and a corporate
proxy will break half of these. Calling that a scanner defect would train you to ignore the
output, which is the one thing a self-test must not do.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pqc_scan import profile as rule_files
from pqc_scan.collectors import VALIDATION_FINDINGS
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.scoring import Scorer

PASS, FAIL, UNREACHABLE = "PASS", "FAIL", "UNREACHABLE"

# Reasons that mean "the network in between refused", as opposed to "the scanner is wrong".
NETWORK_REASONS = {
    "timeout", "tcp_connect_timeout", "dns_failure", "site_unreachable", "no_ike_response",
    "ike_probe_failed", "unsupported_protocol", "spi_mismatch",
    # A public test server that rate-limits us is declining to serve, not failing a check.
    "service_unavailable",
    # The connection was cut before anything was measured. 3des.badssl.com does this on
    # some runs and answers on the next; that is the server's load, not a wrong answer.
    "connection_reset",
    # The port is not TLS but the server would not answer a second connection to tell us
    # what it is. That is throttling, not a wrong answer.
    "protocol_undetermined",
}


@dataclass
class CaseResult:
    name: str
    endpoint: str
    status: str
    detail: str = ""
    # The endpoint answered and one connection of the scan did not. Worth one more try.
    try_again: bool = False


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
    return {(str(case["host"]).lower(), int(case["port"])) for case in shared.get("cases", [])}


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


# What a case can expect that comes from the key exchange: the group, the state and band it
# gives, and the confidentiality score it is the largest part of.
KEY_EXCHANGE_EXPECTATIONS = ("readiness", "measured", "group_contains", "min_confidentiality", "min_band", "max_band")


def _depends_on_key_exchange(expect: dict[str, Any]) -> bool:
    """Does this case need the probe that reads the key exchange to have answered?

    It does when it expects anything the key exchange decides: the group, the readiness
    state, the band, the confidentiality score, or that the endpoint was measured at all.
    An expected finding counts too, unless it is a verdict of certificate validation: which
    findings a key exchange raises is the profile's business, so the self-test does not
    guess, and judges only the verdicts it knows come from elsewhere.
    """
    return any(key in expect for key in KEY_EXCHANGE_EXPECTATIONS) or any(
        not _is_verdict(needle) for needle in _needles(expect)
    )


def check(case: dict[str, Any], finding: HostFinding) -> CaseResult:
    endpoint = f"{case['host']}:{case['port']}"
    expect = case.get("expect", {}) or {}
    problems: list[str] = []

    if finding.not_testable_reason in NETWORK_REASONS:
        return CaseResult(
            case["name"], endpoint, UNREACHABLE,
            f"not reachable from here ({finding.not_testable_reason})",
        )

    if finding.observations.get("certificate_validation_not_observed") and _depends_on_validation(expect):
        # The certificate was read and the connection that validates it gave no answer. The
        # scan says so on the row. For a case about validation that is a network failure
        # like any other: the case was not reached. Counting it would be judging a
        # certificate nobody validated, and that goes wrong both ways: a missing "expired"
        # would be a fault of the scanner, and a "no validation failure" would be a pass.
        # A case about the first connection (key exchange, version, cipher, band) is judged
        # as always: that connection answered.
        return CaseResult(
            case["name"], endpoint, UNREACHABLE,
            "not reachable from here (certificate validation not observed)", try_again=True,
        )

    # The handshake answered and the probe that reads the key exchange did not. Nothing the
    # key exchange decides can be judged, so a case that needs it was not reached, and it is
    # tried once more. What came from elsewhere is still judged, so a certificate verdict
    # that is wrong on such a row is still wrong.
    unseen = bool(finding.observations.get("key_exchange_not_observed")) and _depends_on_key_exchange(expect)
    if unseen:
        expect = {
            key: value for key, value in expect.items() if key not in KEY_EXCHANGE_EXPECTATIONS
        } | {
            key: [item for item in expect.get(key) or [] if _is_verdict(str(item))]
            for key in ("findings", "absent") if key in expect
        }

    if "service" in expect and finding.service != expect["service"]:
        problems.append(f"service {finding.service!r}, expected {expect['service']!r}")

    if "readiness" in expect and finding.pq_readiness != expect["readiness"]:
        problems.append(f"readiness {finding.pq_readiness!r}, expected {expect['readiness']!r}")

    if expect.get("measured") and finding.confidentiality_score is None:
        # The failure mode this tool exists to avoid: going quiet on the hosts that matter.
        problems.append("not measured (no confidentiality score)")

    if "group_contains" in expect:
        needle = str(expect["group_contains"]).lower()
        if needle not in (finding.negotiated_group or "").lower():
            problems.append(f"group {finding.negotiated_group!r} does not contain {needle!r}")

    observed = _findings(finding)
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
        return CaseResult(case["name"], endpoint, FAIL, "; ".join(problems))
    if unseen:
        return CaseResult(
            case["name"], endpoint, UNREACHABLE,
            "not reachable from here (key exchange not observed)", try_again=True,
        )
    return CaseResult(case["name"], endpoint, PASS)


async def run_cases_with_findings(
    cases: list[dict[str, Any]], timeout: float = 10.0, concurrency: int = 4,
    engine: RuleEngine | None = None,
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
    outside = [
        f"{case['host']}:{case.get('port', 443)}" for case in cases
        if (str(case["host"]).lower(), int(case.get("port", 443))) not in allowed
    ]
    if outside:
        raise rule_files.ProfileError(
            f"self-test cases name endpoints that are not in {SHARED_HOSTS_FILE}: {', '.join(outside)}"
        )
    context = ProbeContext(engine=engine, timeout=timeout)
    semaphore = asyncio.Semaphore(concurrency)
    host_locks: dict[str, asyncio.Lock] = {}
    findings: dict[int, HostFinding] = {}

    async def one(index: int, case: dict[str, Any], patience: float | None = None) -> CaseResult:
        target = Target(
            hostname=case["host"],
            port=case.get("port", 443),
            protocol=case.get("protocol"),
            criticality=case.get("criticality", "medium"),
            classification=case.get("level"),
            system_name=case.get("name", "reference endpoint"),
            data_lifetime_years=case.get("data_lifetime_years", 5),
            owner="Self-test",
        )
        attempt = context if patience is None else ProbeContext(
            engine=engine, timeout=patience, certificates=context.certificates
        )
        domain = ".".join(case["host"].rsplit(".", 2)[-2:])
        lock = host_locks.setdefault(domain, asyncio.Lock())
        async with semaphore, lock:
            try:
                finding = await run_probe(target, attempt)
            except Exception as error:
                return CaseResult(
                    case["name"], f"{case['host']}:{case['port']}", FAIL,
                    f"probe raised {type(error).__name__}: {error}",
                )
        scorer.calculate_scores(finding, context.certificates, engine)
        scorer.assign_readiness_band(finding)
        scorer.list_validation_failures(finding)
        findings[index] = finding
        return check(case, finding)

    results = list(await asyncio.gather(*(one(i, c) for i, c in enumerate(cases))))
    for index, result in enumerate(results):
        if result.status != FAIL and not result.try_again:
            continue
        await asyncio.sleep(1.0)
        retry = await one(index, cases[index], patience=timeout * 2.5)
        if retry.status == PASS:
            retry.detail = "passed on retry (first attempt hit a transient network failure)"
        results[index] = retry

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
