"""Offline checks that need no network: rule integrity, scoring invariants, output artifacts.

These answer questions a live scan cannot. A live scan tells you the tool reached a server and
agreed with a known answer; these tell you the rule profile is internally coherent, that the
scoring cannot be gamed, and that every output format is still well formed. They run in about
a second and need nothing but the repository.
"""
from __future__ import annotations

import csv
import itertools
import json
import re
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from pqc_scan import profile as rule_files
from pqc_scan import schema
from pqc_scan.cbom import build_cbom
from pqc_scan.models import CertificateData, HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.reporters import Reporter
from pqc_scan.scoring import Scorer


@dataclass
class CheckResult:
    suite: str
    name: str
    ok: bool
    detail: str = ""
    # The profile the check was run for. Empty for a check that concerns no single profile.
    profile: str = ""


def _result(suite: str, name: str, problems: Iterable[str]) -> CheckResult:
    problems = [p for p in problems if p]
    return CheckResult(suite, name, not problems, "; ".join(problems[:6]))


# --------------------------------------------------------------------------------------
# Rule profile integrity. Every check here takes the name of the profile it examines.
# --------------------------------------------------------------------------------------

def _rule_files(name: str) -> list[tuple[Path, str]]:
    """The files that make up one profile, each with the schema it must follow."""
    block = RuleEngine(name).rules["profile"]
    files = [
        (rule_files.RULES_DIR / f"{name}.yaml", "PROFILE"),
        (rule_files.companion_path(block, "scoring"), "SCORING"),
    ]
    if (block.get("files") or {}).get("selftest"):
        files.append((rule_files.companion_path(block, "selftest"), "SELFTEST"))
    return files


def _cited_references(name: str, pattern: re.Pattern[str]) -> set[str]:
    """Every reference of this profile's standard that PQScan writes anywhere.

    The profile's own files, the shared rule files, and the code. A reference in a comment
    counts: a reader takes it as a citation whether or not a program reads it.
    """
    paths = [path for path, _ in _rule_files(name)]
    paths += [rule_files.RULES_DIR / "common.yaml", rule_files.RULES_DIR / "port_map.yaml"]
    paths += sorted(Path(__file__).resolve().parent.glob("*.py"))
    found: set[str] = set()
    for path in paths:
        found.update(pattern.findall(path.read_text(encoding="utf-8", errors="replace")))
    return found


def check_references(name: str) -> CheckResult:
    """Every reference PQScan cites must exist in the standard's own list.

    The ISM is reissued quarterly and control numbers are retired, so a citation that was
    right last quarter can silently stop being right. Reporting a client against a control
    that no longer exists is the kind of error that costs credibility rather than a rerun.
    The same holds for any standard: its section numbers move between editions.
    """
    block = RuleEngine(name).rules["profile"]
    pattern, known, list_name, version = rule_files.reference_list(block)
    if not known:
        return CheckResult("rules", "reference numbers exist", False, f"{list_name} lists no references")
    cited = _cited_references(name, pattern)
    # A reference the standard has published and its list does not have yet is allowed when
    # the profile names where it is printed. Once the list has it, the entry has done its job.
    provisional = rule_files.provisional_references(block)
    waiting = sorted(set(provisional) - known)
    arrived = sorted(set(provisional) & known)
    unknown = sorted(cited - known - set(waiting))
    detail = f"{len(unknown)} not in {list_name}: {', '.join(unknown[:8])}" if unknown else ""
    result = _result("rules", "reference numbers exist", [detail])
    if result.ok:
        edition = "" if version == "unknown" else f" (catalog {version})"
        listed = len(cited - set(waiting))
        result.detail = f"{listed} citations in {list_name}{edition}"
        if waiting:
            catalog = block["references"].get("catalog") or list_name
            result.detail += f"; provisional, not yet in {catalog}: " + ", ".join(
                f"{ref} ({provisional[ref]['document']}, page {provisional[ref]['page']})" for ref in waiting
            )
        if arrived:
            result.detail += f"; now in {list_name}, so their provisional entries can go: {', '.join(arrived)}"
    return result


def check_rule_files(name: str) -> CheckResult:
    """The profile's files follow the contract: known keys, right types, nothing written twice.

    Loading already refuses a file that breaks these, so a failure here means the loader and
    this check disagree. It also counts the entries marked `verify:`, so a reading of unclear
    text is never forgotten.
    """
    problems: list[str] = []
    marks = 0
    for path, kind in _rule_files(name):
        report = schema.check_file(path, getattr(schema, kind))
        problems += [str(item) for item in report.problems]
        marks += report.verify_marks
    result = _result("rules", "rule files follow the contract", problems)
    if result.ok and marks:
        result.detail = f"{marks} entries marked verify: still to confirm against the source"
    return result


def check_strings_quoted(name: str) -> CheckResult:
    """Every string in a rule file is written in quotes.

    An unquoted name is one edit away from a YAML keyword: `no` is false, `on` is true,
    `1.2` is a number and `null` is nothing at all. Quoting all of them means nobody has to
    remember which are safe.
    """
    problems: list[str] = []
    for path, kind in [*_rule_files(name), (rule_files.RULES_DIR / "common.yaml", "COMMON")]:
        problems += [str(item) for item in schema.check_file(path, getattr(schema, kind)).unquoted]
    return _result("rules", "every string is quoted", problems)


def check_no_null_tokens(name: str) -> CheckResult:
    """No algorithm list may contain a YAML null.

    A bare `null` in a list parses as None, not the string "null". That silently disabled the
    NULL-cipher check and let an unencrypted endpoint score better than a 3DES one.
    """
    problems: list[str] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, f"{path}.{key}")
        elif isinstance(node, list):
            for index, value in enumerate(node):
                if value is None:
                    problems.append(f"{path}[{index}] is a YAML null")
                else:
                    walk(value, f"{path}[{index}]")

    for path in [*(path for path, _ in _rule_files(name)), rule_files.RULES_DIR / "common.yaml"]:
        walk(yaml.safe_load(path.read_text(encoding="utf-8")), path.name)
    return _result("rules", "no YAML nulls in algorithm lists", problems)


def check_classification_tables(name: str) -> CheckResult:
    """Every table uses only the classifications the profile declares, and no algorithm
    sits in two of them. Checked for the base tables and for every level's."""
    engine = RuleEngine(name)
    declared = set(engine.classes)
    problems: list[str] = []
    for where, table in rule_files._tables(engine.rules):
        unexpected = set(table) - declared - {schema.NO_ENCRYPTION}
        if unexpected:
            problems.append(f"{where}: undeclared classifications {sorted(unexpected)}")
            continue
        seen: dict[str, str] = {}
        for bucket, entries in table.items():
            # NO_ENCRYPTION is deliberately an overlay on the not-accepted list, not a rival
            # bucket: a NULL cipher is both unaccepted and absent encryption, and the scorer
            # adds a separate penalty for the second fact.
            if bucket == schema.NO_ENCRYPTION:
                continue
            for entry in entries or []:
                key = str(entry).lower()
                if key in seen:
                    problems.append(f"{where}: {entry!r} in both {seen[key]} and {bucket}")
                seen[key] = bucket
    return _result("rules", "classification tables are well formed", problems)


def check_selftest_cases(name: str) -> CheckResult:
    """A profile's live cases stay inside the shared host list and expect things that exist.

    rules/selftest.yaml is the full list of hosts PQScan contacts on its own. A new profile
    may ask different questions of those hosts; it may not add hosts. And an expectation
    that names a readiness state or a level the profile does not have could never be met.
    """
    from pqc_scan.selftest import SHARED_HOSTS_FILE, allowed_endpoints, load_cases, not_an_endpoint

    engine = RuleEngine(name)
    cases = load_cases(name)
    if not cases:
        result = _result("rules", "self-test cases are valid", [])
        result.detail = "the profile names no live cases"
        return result
    allowed = allowed_endpoints()
    states = {item["name"] for item in engine.readiness_states} | set(schema.RESERVED_READINESS)
    levels = set(engine.rules["profile"]["levels"])
    problems: list[str] = []
    for case in cases:
        label = case.get("name", "?")
        why = not_an_endpoint(case, allowed)
        if why:
            problems.append(f"{label}: {why}" + ("" if case.get("local") else f" is not in {SHARED_HOSTS_FILE}"))
        expect = case.get("expect") or {}
        if "readiness" in expect and expect["readiness"] not in states:
            problems.append(f"{label}: readiness {expect['readiness']!r} is not a state of this profile")
        if case.get("level") is not None and case["level"] not in levels:
            problems.append(f"{label}: level {case['level']!r} is not a level of this profile")
        for key in ("max_band", "min_band"):
            if key in expect and not 0 <= expect[key] <= 5:
                problems.append(f"{label}: {key} {expect[key]} is outside 0 to 5")
        for need in case.get("needs") or []:
            if need not in rule_files.resolver_checks():
                problems.append(f"{label}: needs {need!r}, which is not in common.yaml resolver_checks")
    result = _result("rules", "self-test cases are valid", problems)
    if result.ok:
        local = sum(bool(case.get("local")) for case in cases)
        result.detail = f"{len(cases)} live cases, all on hosts in {SHARED_HOSTS_FILE}" + (
            f" but {local}, which run on this machine" if local else "")
    return result


def check_port_map_matches_probes() -> CheckResult:
    """Every protocol the port map names must actually be implemented.

    These are two lists that have to agree and nothing used to check that they did: the map
    advertised starttls:mysql, no prelude implemented it, and every MySQL target came back
    unsupported_protocol without anyone noticing.
    """
    from pqc_scan.collectors import SUPPORTED_STARTTLS
    from pqc_scan.probes import PROBES

    mapping = yaml.safe_load((rule_files.RULES_DIR / "port_map.yaml").read_text()).get("ports", {})
    problems: list[str] = []
    for port, protocol in mapping.items():
        name = str(protocol)
        if name.startswith("starttls:"):
            if name not in SUPPORTED_STARTTLS:
                problems.append(f"port {port}: {name} has no prelude")
        elif name.split(":", 1)[0] not in PROBES:
            problems.append(f"port {port}: {name} has no probe")
    return _result("rules", "port map matches the implemented probes", problems)


def check_docs_and_metadata_agree() -> CheckResult:
    """The packaged version, the changelog and the docs must not drift apart.

    Every report carries the tool version, so a version that disagrees with what was
    released is a support problem forever.
    """
    from pqc_scan.cli import TOOL_VERSION

    root = Path(__file__).resolve().parent.parent
    problems: list[str] = []
    if "unknown" in TOOL_VERSION:
        problems.append("the package is not installed, so the version cannot be read")

    # The repository files are not shipped in the wheel, so this half of the check only
    # applies in a source checkout. An installed copy is not missing its README; it simply
    # does not carry one, and reporting that as a failure would cry wolf on every user.
    if not (root / "pyproject.toml").exists():
        result = _result("rules", "version, changelog and docs agree", problems)
        if result.ok:
            result.detail = f"version {TOOL_VERSION} (installed; repository files not checked)"
        return result

    # Between releases the version comes from git as something like 0.5.2.dev3+g1a2b3c4,
    # which no changelog names. Only a tagged release has to have its entry.
    changelog = root / "CHANGELOG.md"
    released = re.fullmatch(r"\d+\.\d+\.\d+", TOOL_VERSION) is not None
    if released and changelog.exists() and TOOL_VERSION not in changelog.read_text(encoding="utf-8"):
        problems.append(f"CHANGELOG.md has no entry for {TOOL_VERSION}")
    for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "LICENSE"):
        if not (root / name).exists():
            problems.append(f"{name} is missing")
    docs = root / "docs"
    if docs.exists():
        for link in ("getting-started", "scanning", "scoring", "ism-coverage", "outputs", "ci",
                     "architecture"):
            if not (docs / f"{link}.md").exists():
                problems.append(f"docs/{link}.md is linked from the README but missing")
    result = _result("rules", "version, changelog and docs agree", problems)
    if result.ok:
        result.detail = f"version {TOOL_VERSION}, changelog and docs present"
    return result


def check_coverage_doc_is_complete(name: str) -> CheckResult:
    """Every reference the tool cites must appear on the profile's coverage page.

    The claim that sells this tool is that its findings carry the standard's own reference
    numbers. A coverage page that has quietly fallen behind the rule profile, or a headline
    count nobody can reproduce by counting the table, undermines exactly that claim. This
    keeps them honest without anyone having to remember.

    The page has a "## Measured" part and a "## Not observable" part. A reference the tool
    cites has to be in one of them: listing what cannot be seen is as much the point as
    listing what can.
    """
    root = Path(__file__).resolve().parent.parent
    # Not shipped in the wheel; see check_docs_and_metadata_agree for why this is skipped.
    if not (root / "pyproject.toml").exists():
        result = _result("rules", "coverage page matches the rules", [])
        result.detail = "installed; repository files not checked"
        return result

    block = RuleEngine(name).rules["profile"]
    page = (block.get("files") or {}).get("coverage")
    if not page or "/" in page or "\\" in page or ".." in page:
        return CheckResult("rules", "coverage page matches the rules", False,
                           "the profile names no coverage page (profile.files.coverage)")
    path = root / "docs" / page
    if not path.is_file():
        return CheckResult("rules", "coverage page matches the rules", False, f"docs/{page} is missing")
    coverage = path.read_text(encoding="utf-8")
    if "## Measured" not in coverage or "## Not observable" not in coverage:
        return CheckResult("rules", "coverage page matches the rules", False,
                           f'docs/{page} needs a "## Measured" and a "## Not observable" part')

    pattern, _, _, _ = rule_files.reference_list(block)
    measured = set(pattern.findall(
        coverage[coverage.index("## Measured"):coverage.index("## Not observable")]
    ))
    on_page = set(pattern.findall(coverage))
    problems = [
        f"{reference} is cited by the tool but missing from docs/{page}"
        for reference in sorted(_cited_references(name, pattern) - on_page)
    ]
    # A check the profile marks as no part of its standard is shown in no report. The page
    # is the one place that says so, so it has to name each one.
    problems += [
        f"{check} is marked not_in_standard and docs/{page} does not name it"
        for check in RuleEngine(name).checks_not_in_standard()
        if f"`{check}`" not in coverage
    ]
    # The README speaks for the profile a scan uses when none is named, so its count is
    # checked against that profile's page only.
    if name == RuleEngine().profile_name:
        readme = (root / "README.md").read_text(encoding="utf-8")
        claimed = re.search(r"\*\*(\d+) controls", readme) or re.search(r"(\d+) controls across", readme)
        if claimed and int(claimed.group(1)) != len(measured):
            problems.append(
                f"README claims {claimed.group(1)} controls; the coverage page lists {len(measured)}"
            )
    result = _result("rules", "coverage page matches the rules", problems)
    if result.ok:
        result.detail = f"{len(measured)} references measured, every cited one is on the page"
    return result


def check_weights_complete(name: str) -> CheckResult:
    """Every classification must have a weight, or scoring raises KeyError mid-scan."""
    engine = RuleEngine(name)
    weights = engine.scoring
    problems: list[str] = []
    for axis, key in (("confidentiality", "key_exchange"), ("authentication", "signature_algorithm")):
        table = (weights.get(axis) or {}).get(key) or {}
        missing = set(engine.classes) - set(table)
        if missing:
            problems.append(f"{axis}.{key} missing {sorted(missing)}")
    for axis in ("confidentiality", "authentication"):
        multipliers = (weights.get(axis) or {}).get("criticality_multiplier") or {}
        missing = {"low", "medium", "high"} - set(multipliers)
        if missing:
            problems.append(f"{axis}.criticality_multiplier missing {sorted(missing)}")
    return _result("rules", "scoring weights are complete", problems)


def check_remediation_coverage(name: str) -> CheckResult:
    """Every classification that can be reported must have remediation advice to offer."""
    from pqc_scan.remediation import actions_for

    problems: list[str] = []
    engine = RuleEngine(name)
    for value in engine.classes[1:]:
        finding = HostFinding(target=Target(hostname="x.example"))
        finding.rule_findings = [f"key_exchange {value}"]
        finding.pq_readiness = engine.classical_state
        finding.pq_status = "not_supported"
        try:
            actions_for(finding, engine)
        except Exception as error:
            problems.append(f"{value}: {type(error).__name__}: {error}")
    return _result("rules", "remediation advice resolves", problems)


# --------------------------------------------------------------------------------------
# Scoring invariants
# --------------------------------------------------------------------------------------

def _scored(name: str | None = None, **kwargs: Any) -> HostFinding:
    """One TLS endpoint, described by keyword, scored and banded under a profile."""
    engine = RuleEngine(name) if name else RuleEngine()
    scorer = Scorer(engine)
    target = Target(
        hostname="x.example", port=443,
        criticality=kwargs.pop("criticality", "medium"),
        data_lifetime_years=kwargs.pop("data_lifetime_years", 0),
    )
    finding = HostFinding(target=target, service="tls", **kwargs)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def check_weaker_crypto_never_scores_better(name: str) -> CheckResult:
    """The central invariant. If it can be violated, every number in the report is suspect.

    The ladder is read from the profile, not written here: one TLS group from each
    classification, best first, all on TLS 1.3 with the same cipher. Each rung must score no
    better than the one above it.

    One more comparison stands apart from the ladder: a classical group on TLS 1.2 with a CBC
    cipher must not score better than the same group on TLS 1.3. It used to be hung on the
    end of the ladder, so it was compared with whatever rung came last, a different group.
    Under the ISM both sides sat at the cap and nothing showed. Under a profile that accepts
    one classical group and rejects another, the rejected group on TLS 1.3 rightly scores
    worse than the accepted one on TLS 1.2, and the check called that a fault.
    """
    engine = RuleEngine(name)
    table = engine.rules.get("key_exchange_groups", {})
    offered = set(rule_files.tls_group_codepoints())
    modern = ("TLSv1.3", "TLS_AES_256_GCM_SHA384")
    ladder: list[tuple[str, str, str]] = []
    for classification in engine.classes:
        group = next((g for g in table.get(classification) or [] if g in offered), None)
        if group:
            ladder.append((group, *modern))
    comparisons = list(itertools.pairwise(ladder))
    classical = next((g for g, _, _ in ladder if not rule_files.is_post_quantum(g)), None)
    if classical:
        comparisons.append(((classical, *modern), (classical, "TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")))
    problems: list[str] = []
    if not comparisons:
        problems.append("the profile classifies too few TLS groups to compare")

    def scored(group: str, version: str, cipher: str) -> tuple[str, int | None]:
        finding = _scored(
            name, negotiated_group=group, tls_version=version, cipher_suite=cipher,
            pq_status="supported" if rule_files.is_post_quantum(group) else "not_supported",
        )
        return f"{group} on {version}", finding.confidentiality_score

    for upper, lower in comparisons:
        (stronger, high), (weaker, low) = scored(*upper), scored(*lower)
        if high is None or low is None:
            problems.append(f"{stronger} or {weaker} produced no score")
        elif high > low:
            problems.append(f"{stronger} scored {high}, worse than {weaker} at {low}")
    return _result("scoring", "stronger crypto always scores better", problems)


def check_no_encryption_is_the_worst_case(name: str) -> CheckResult:
    """A NULL cipher must never outrank a weak-but-real one."""
    problems: list[str] = []
    null_cipher = _scored(
        name, negotiated_group="secp256r1", tls_version="TLSv1.2",
        cipher_suite="TLS_ECDHE_RSA_WITH_NULL_SHA", obsolete_tls_only=True,
        max_supported_tls="TLSv1.2",
    )
    triple_des = _scored(
        name, negotiated_group="secp256r1", tls_version="TLSv1.2",
        cipher_suite="TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", obsolete_tls_only=True,
        max_supported_tls="TLSv1.2",
    )
    if (null_cipher.confidentiality_score or 0) < (triple_des.confidentiality_score or 0):
        problems.append(
            f"NULL scored {null_cipher.confidentiality_score}, better than 3DES at "
            f"{triple_des.confidentiality_score}"
        )
    return _result("scoring", "no encryption is the worst case", problems)


def check_scores_stay_in_range(name: str) -> CheckResult:
    """No combination may exceed the cap or go negative."""
    problems: list[str] = []
    for criticality in ("low", "medium", "high"):
        for lifetime in (0, 6, 20):
            finding = _scored(
                name, negotiated_group="diffie-hellman-group1-sha1", tls_version="SSLv3",
                cipher_suite="TLS_RSA_WITH_NULL_MD5", criticality=criticality,
                data_lifetime_years=lifetime, obsolete_tls_only=True, max_supported_tls="SSLv3",
                validation_failures=["expired", "self_signed", "hostname_mismatch"],
            )
            for axis, score in (("conf", finding.confidentiality_score), ("auth", finding.authentication_score)):
                if score is not None and not 0 <= score <= 100:
                    problems.append(f"{axis}={score} at criticality={criticality} lifetime={lifetime}")
    return _result("scoring", "scores stay within 0-100", problems)


def check_unmeasured_is_never_compliant(name: str) -> CheckResult:
    """An endpoint we could not measure must never present as a pass."""
    finding = _scored(name, negotiated_group="unknown", pq_status="not_determinable")
    problems: list[str] = []
    if finding.confidentiality_score is not None:
        problems.append(f"unmeasured endpoint scored {finding.confidentiality_score}")
    if finding.pq_readiness != "unknown":
        problems.append(f"readiness {finding.pq_readiness!r}, expected 'unknown'")
    if finding.readiness_band is not None:
        problems.append(f"band {finding.readiness_band}, expected none")
    return _result("scoring", "unmeasured is never reported as compliant", problems)


def check_band_ignores_criticality(name: str) -> CheckResult:
    """The band describes the endpoint, so the CSV's criticality column must not move it.

    It used to: band 2 was a limit on the weighted score, so one server was "Sound classical"
    at low criticality and "Dated" at medium.
    """
    problems: list[str] = []
    for group, version, cipher in (
        ("x25519", "TLSv1.3", "TLS_AES_256_GCM_SHA384"),
        ("secp256r1", "TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
        ("X25519MLKEM768", "TLSv1.3", "TLS_AES_128_GCM_SHA256"),
    ):
        bands = {
            level: _scored(name, negotiated_group=group, tls_version=version, cipher_suite=cipher,
                           pq_status="not_supported" if "MLKEM" not in group else "supported",
                           criticality=level).readiness_band
            for level in ("low", "medium", "high")
        }
        if len(set(bands.values())) != 1:
            problems.append(f"{group} {version}: {bands}")
    return _result("scoring", "the band does not depend on criticality", problems)


def check_pqcmm_ordering(name: str) -> CheckResult:
    """Readiness must never lower a band, and a broken endpoint must sit at 0."""
    problems: list[str] = []
    hybrid = _scored(name, negotiated_group="X25519MLKEM768", tls_version="TLSv1.3",
                     cipher_suite="TLS_AES_128_GCM_SHA256", pq_status="supported")
    classical = _scored(name, negotiated_group="x25519", tls_version="TLSv1.3",
                        cipher_suite="TLS_AES_128_GCM_SHA256", pq_status="not_supported")
    if (hybrid.readiness_band or 0) < (classical.readiness_band or 0):
        problems.append(
            f"hybrid banded {hybrid.readiness_band}, below classical at {classical.readiness_band}"
        )
    broken = _scored(name, negotiated_group="x25519", tls_version="TLSv1.3",
                     cipher_suite="TLS_AES_256_GCM_SHA384",
                     validation_failures=["no_tls_offered"])
    if broken.readiness_band != 0:
        problems.append(f"plaintext service banded {broken.readiness_band}, expected 0")
    return _result("scoring", "readiness bands are correctly ordered", problems)


# --------------------------------------------------------------------------------------
# Output artifacts
# --------------------------------------------------------------------------------------

def _sample(name: str | None = None) -> tuple[list[HostFinding], dict[str, CertificateData]]:
    engine = RuleEngine(name) if name else RuleEngine()
    scorer = Scorer(engine)

    def ssh(category: str, algorithm: str) -> dict[str, Any]:
        return {"name": algorithm, "classification": engine.classify_ssh(category, algorithm),
                "in_use": False}

    def ike(category: str, transform: str) -> dict[str, Any]:
        return {"name": transform, "classification": engine.classify_ipsec(category, transform),
                "in_use": True}

    certificate = CertificateData(
        fingerprint_sha256="a" * 64, subject_cn="example.gov.au", issuer="CN=Test CA",
        # Filled in the way the certificate parser fills it in, so the sample is judged as a
        # scanned certificate is. It said "rsaEncryption", OpenSSL's name for the key, which
        # no profile lists, and it left both classifications empty: every run of these
        # checks warned that the key was unrecognised, and the sample's key and signature
        # were both scored as unknown.
        pub_key_algo="RSA", pub_key_size=2048, sig_algo="sha256WithRSAEncryption", sig_hash="sha256",
        pub_key_classification=engine.classify_public_key("RSA"),
        sig_classification=engine.classify_signature("sha256WithRSAEncryption"),
        usages=["example.gov.au:443 (tls)"],
    )
    findings = [
        HostFinding(target=Target(hostname="tls.example", port=443), service="tls",
                    version="TLSv1.3", tls_version="TLSv1.3", negotiated_group="X25519MLKEM768",
                    cipher_suite="TLS_AES_256_GCM_SHA384", pq_status="supported",
                    certificate_fingerprints=["a" * 64]),
        HostFinding(target=Target(hostname="ssh.example", port=22), service="ssh",
                    version="SSH-2.0", negotiated_group="mlkem768x25519-sha256",
                    algorithms={"key_exchange": [ssh("key_exchange", "mlkem768x25519-sha256")],
                                "signature": [ssh("host_keys", "rsa-sha2-512")]}),
        HostFinding(target=Target(hostname="vpn.example", port=500), service="ipsec",
                    version="IKEv2", negotiated_group="ECP_384", cipher_suite="ENCR_AES_GCM_16",
                    algorithms={"key_exchange": [ike("dh_groups", "ECP_384")],
                                "cipher": [ike("encryption", "ENCR_AES_GCM_16")],
                                "mac": [ike("integrity", "NONE")]}),
        HostFinding(target=Target(hostname="mail.example", port=0), service="domain",
                    version="domain", negotiated_group="n/a",
                    validation_failures=[engine.cite("spf_absent")]),
        HostFinding(target=Target(hostname="dead.example", port=443), service="tls",
                    not_testable_reason="timeout"),
    ]
    for finding in findings:
        scorer.calculate_scores(finding, {"a" * 64: certificate}, engine)
        scorer.assign_readiness_band(finding)
    return findings, {"a" * 64: certificate}


def check_outputs(name: str) -> list[CheckResult]:
    """Every output format must be produced and well formed, for every service type."""
    findings, certificates = _sample(name)
    engine = RuleEngine(name)
    results: list[CheckResult] = []
    reporter = Reporter(
        findings, certificates, engine.profile_name, engine=engine,
        metadata={"operator": "selftest", "engagement": "selftest", "authorised": True,
                  "probe_method": "native", "rules_version": engine.rules.get("profile", {}).get("rules_version")},
    )
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)

        problems: list[str] = []
        try:
            html_path = base / "report.html"
            reporter.write_html(str(html_path))
            html = html_path.read_text(encoding="utf-8")
            if "<html" not in html.lower():
                problems.append("HTML has no root element")
            for finding in findings:
                if finding.target.hostname not in html:
                    problems.append(f"{finding.target.hostname} missing from HTML")
            # An artifact that reaches out to the network leaks who read the report.
            for pattern in ('src="http', "<link", "@import"):
                if pattern in html:
                    problems.append(f"HTML is not self-contained ({pattern})")
        except Exception as error:
            problems.append(f"{type(error).__name__}: {error}")
        results.append(_result("outputs", "HTML report", problems))

        problems = []
        try:
            csv_path = base / "findings.csv"
            reporter.write_csv(str(csv_path))
            with csv_path.open() as handle:
                rows = list(csv.reader(handle))
            if len(rows) != len(findings) + 1:
                problems.append(f"{len(rows) - 1} data rows for {len(findings)} findings")
            if len({len(r) for r in rows}) != 1:
                problems.append("rows have inconsistent column counts")
        except Exception as error:
            problems.append(f"{type(error).__name__}: {error}")
        results.append(_result("outputs", "CSV export", problems))

        problems = []
        try:
            payload = json.loads(json.dumps(
                {"findings": [json.loads(f.model_dump_json()) for f in findings]}
            ))
            if len(payload["findings"]) != len(findings):
                problems.append("finding count changed through serialisation")
            required = {"target", "service", "pq_readiness", "confidentiality_score", "readiness_band"}
            missing = required - set(payload["findings"][0])
            if missing:
                problems.append(f"JSON missing {sorted(missing)}")
        except Exception as error:
            problems.append(f"{type(error).__name__}: {error}")
        results.append(_result("outputs", "JSON export", problems))

        problems = []
        try:
            document = build_cbom(findings, certificates, rules_version="test", engine=engine)
            if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.6":
                problems.append("not a CycloneDX 1.6 document")
            refs = [c["bom-ref"] for c in document["components"]]
            if len(refs) != len(set(refs)):
                problems.append("duplicate bom-ref values")
            kinds = {c["cryptoProperties"]["assetType"] for c in document["components"]}
            for expected in ("algorithm", "protocol", "certificate"):
                if expected not in kinds:
                    problems.append(f"no {expected} components")
            json.dumps(document)  # must be serialisable
        except Exception as error:
            problems.append(f"{type(error).__name__}: {error}")
        results.append(_result("outputs", "CycloneDX CBOM", problems))

    return results


def check_every_service_scores(name: str) -> CheckResult:
    """Each probe's output must survive scoring, so one protocol cannot break a whole scan."""
    findings, _ = _sample(name)
    problems: list[str] = []
    for finding in findings:
        if finding.not_testable_reason:
            continue
        if finding.confidentiality_score is None and finding.authentication_score is None:
            problems.append(f"{finding.service}: no score produced")
    return _result("scoring", "every service type scores", problems)


def check_profile_names() -> CheckResult:
    """Every profile file follows the name rule, and no two profiles share a short name.

    A profile whose file is misnamed is never loaded, so without this check it would simply
    be missing from every other check, and nobody would be told.
    """
    problems = [
        f"{name} is not loaded: a profile file is named with lower-case letters, digits and "
        f"underscores, 2 to 32 characters, starting with a letter"
        for name in rule_files.misnamed_profiles()
    ]
    seen: dict[str, str] = {}
    blocks = rule_files.profile_blocks()
    for name, block in blocks.items():
        for alias in block.get("aliases") or []:
            key = str(alias).lower()
            if key in blocks and key != name:
                problems.append(f"{name}: alias {alias!r} is the name of another profile")
            elif key in seen and seen[key] != name:
                problems.append(f"alias {alias!r} is used by both {seen[key]} and {name}")
            seen[key] = name
    return _result("rules", "profile names and short names are valid", problems)


# Checks that concern no single profile.
SHARED_CHECKS: list[Callable[[], Any]] = [
    check_profile_names, check_port_map_matches_probes, check_docs_and_metadata_agree,
]

# Checks run once for every profile in the rules folder, each given the profile's name. A new
# profile is covered the moment its file exists; nothing here names one.
PROFILE_CHECKS: list[Callable[[str], Any]] = [
    check_rule_files, check_strings_quoted, check_references, check_no_null_tokens,
    check_classification_tables, check_weights_complete, check_remediation_coverage,
    check_coverage_doc_is_complete, check_selftest_cases,
    check_weaker_crypto_never_scores_better, check_no_encryption_is_the_worst_case,
    check_scores_stay_in_range, check_unmeasured_is_never_compliant,
    check_pqcmm_ordering, check_band_ignores_criticality, check_every_service_scores,
    check_outputs,
]


def _run(check: Callable[..., Any], *arguments: str) -> list[CheckResult]:
    try:
        produced = check(*arguments)
    except Exception as error:
        return [CheckResult("?", check.__name__, False, f"{type(error).__name__}: {error}")]
    return produced if isinstance(produced, list) else [produced]


def run_offline_checks() -> list[CheckResult]:
    """Every offline check, for every profile that is installed."""
    results: list[CheckResult] = []
    for check in SHARED_CHECKS:
        results.extend(_run(check))
    names = rule_files.available_profiles()
    if not names:
        results.append(CheckResult("rules", "a profile is installed", False,
                                   "no profile was found in the rules folder"))
    for name in names:
        for profile_check in PROFILE_CHECKS:
            for result in _run(profile_check, name):
                result.profile = name
                # With one profile the name adds nothing. With two, it is the first thing
                # a reader needs to know about a failing line.
                if len(names) > 1:
                    result.name = f"{result.name} [{name}]"
                results.append(result)
    return results
