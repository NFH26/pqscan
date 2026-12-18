"""Export formats: one registry, one writer each."""
import json
import re

import pytest

from pqc_scan import profile
from pqc_scan.checks import _sample
from pqc_scan.exporters import FORMATS, export, resolve
from pqc_scan.parsers import RuleEngine
from pqc_scan.reporters import Reporter

METADATA = {
    "operator": "tester", "engagement": "unit", "authorised": True, "probe_method": "native",
    "profile": "asd_ism", "rules_version": "test", "tool_version": "test", "scan_time": "now",
}


def _reporter(findings, certificates):
    engine = RuleEngine()
    return engine, Reporter(findings, certificates, engine.profile_name, engine=engine, metadata=METADATA)


def test_resolve_defaults_to_every_format():
    assert resolve(None) == list(FORMATS)
    assert resolve("all") == list(FORMATS)


def test_resolve_accepts_a_subset_and_ignores_spacing():
    assert resolve("json, sarif") == ["json", "sarif"]


def test_an_unknown_format_names_itself_and_the_alternatives():
    # A typo must not silently produce nothing; the message has to say what is available.
    with pytest.raises(ValueError) as error:
        resolve("jsonn")
    assert "jsonn" in str(error.value) and "cbom" in str(error.value)


def test_every_format_writes_a_non_empty_file(tmp_path):
    findings, certificates = _sample()
    engine, reporter = _reporter(findings, certificates)
    written = export(str(tmp_path), None, findings, certificates, engine, METADATA, reporter)
    assert len(written) == len(FORMATS)
    for path in written:
        assert path.exists() and path.stat().st_size > 0, path


def test_the_output_directory_is_created(tmp_path):
    findings, certificates = _sample()
    engine, reporter = _reporter(findings, certificates)
    nested = tmp_path / "a" / "b"
    export(str(nested), "json", findings, certificates, engine, METADATA, reporter)
    assert (nested / "findings.json").exists()


def test_json_round_trips_every_finding(tmp_path):
    findings, certificates = _sample()
    engine, reporter = _reporter(findings, certificates)
    export(str(tmp_path), "json", findings, certificates, engine, METADATA, reporter)
    payload = json.loads((tmp_path / "findings.json").read_text())
    assert len(payload["findings"]) == len(findings)
    assert payload["metadata"]["operator"] == "tester"


def test_sarif_is_structurally_valid(tmp_path):
    findings, certificates = _sample()
    engine, reporter = _reporter(findings, certificates)
    export(str(tmp_path), "sarif", findings, certificates, engine, METADATA, reporter)
    document = json.loads((tmp_path / "findings.sarif").read_text())
    assert document["version"] == "2.1.0"
    run = document["runs"][0]
    declared = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    # Every result must reference a declared rule, or a dashboard drops it silently.
    assert {result["ruleId"] for result in run["results"]} <= declared
    assert all(result["level"] in {"error", "warning", "note"} for result in run["results"])


def test_markdown_has_a_row_for_every_finding(tmp_path):
    findings, certificates = _sample()
    engine, reporter = _reporter(findings, certificates)
    export(str(tmp_path), "md", findings, certificates, engine, METADATA, reporter)
    text = (tmp_path / "summary.md").read_text()
    for finding in findings:
        assert finding.target.hostname in text
    assert profile.risk_score_legend() in text


def test_markdown_recommendations_name_their_endpoints(tmp_path):
    """The Markdown export is what gets pasted into a ticket, so it has to say which
    endpoint the change applies to and which service that endpoint runs."""
    findings, certificates = _sample()
    engine, reporter = _reporter(findings, certificates)
    export(str(tmp_path), "md", findings, certificates, engine, METADATA, reporter)
    text = (tmp_path / "summary.md").read_text()
    assert "## Recommendations" in text
    assert "Applies to:" in text
    actionable = [f for f in findings if not f.not_testable_reason]
    assert any(f"{f.target.hostname}:{f.target.port} ({f.service})" in text for f in actionable)


def test_every_registered_format_is_documented():
    for name, fmt in FORMATS.items():
        assert fmt.description and fmt.extension, name
        assert callable(fmt.writer), name


def test_a_not_observed_line_is_a_sarif_note_beside_a_breach(tmp_path):
    import json

    from pqc_scan.exporters import write_sarif
    from pqc_scan.models import HostFinding, Target
    from pqc_scan.parsers import RuleEngine

    engine = RuleEngine("asd_ism")
    finding = HostFinding(
        target=Target(hostname="vpn.example", port=500, protocol="ipsec"), service="ipsec",
        confidentiality_score=100, authentication_score=0,
        rule_findings=["ipsec_encryption_not_aes_gcm (ISM-1771)", "ike_peer_authentication (not observed: it needs credentials)"],
    )
    path = tmp_path / "out.sarif"
    write_sarif(path, [finding], {}, engine, {})
    levels = {item["ruleId"]: item["level"] for item in json.loads(path.read_text())["runs"][0]["results"]}
    assert levels == {"ipsec_encryption_not_aes_gcm": "error", "ike_peer_authentication": "note"}


# --------------------------------------------------------------------------------------
# SARIF and CBOM say which standard judged the results
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", profile.available_profiles())
def test_sarif_and_cbom_name_the_profile_that_judged_the_results(name, tmp_path):
    """Neither file said which standard it was judged by: SARIF carried a tag on each rule and
    nothing on the run, and the CBOM carried the rules version with no name beside it."""
    engine = RuleEngine(name)
    block = engine.rules["profile"]
    findings, certificates = _sample(name)
    metadata = {**METADATA, "profile": name, "rules_version": block["rules_version"]}
    reporter = Reporter(findings, certificates, engine.profile_name, engine=engine, metadata=metadata)
    export(str(tmp_path), "sarif,cbom", findings, certificates, engine, metadata, reporter)

    run = json.loads((tmp_path / "findings.sarif").read_text())["runs"][0]
    assert run["properties"] == {
        "profile": name, "profile_title": block["title"], "rules_version": block["rules_version"],
    }
    listed = json.loads((tmp_path / "cbom.json").read_text())["metadata"]["properties"]
    properties = {item["name"]: item["value"] for item in listed}
    assert len(properties) == len(listed)
    assert properties["pqscan:profile"] == name
    assert properties["pqscan:profile-title"] == block["title"]
    assert properties["pqscan:ruleset"] == block["rules_version"]


def test_a_sarif_file_with_no_finding_still_names_the_profile(tmp_path):
    # The tag on a rule was the only place the standard was named, and a clean run has no rule.
    engine, reporter = _reporter([], {})
    export(str(tmp_path), "sarif", [], {}, engine, METADATA, reporter)
    run = json.loads((tmp_path / "findings.sarif").read_text())["runs"][0]
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []
    assert run["properties"]["profile"] == "asd_ism"
    assert run["properties"]["profile_title"] == engine.rules["profile"]["title"]


def _sarif_run(name: str, tmp_path) -> dict:
    engine = RuleEngine(name)
    findings, certificates = _sample(name)
    metadata = {**METADATA, "profile": name}
    reporter = Reporter(findings, certificates, engine.profile_name, engine=engine, metadata=metadata)
    export(str(tmp_path), "sarif", findings, certificates, engine, metadata, reporter)
    return json.loads((tmp_path / "findings.sarif").read_text())["runs"][0]


def test_an_ism_sarif_run_carries_no_category(tmp_path):
    """Nayef, 16 Dec 2026: asd_ism's SARIF stays as it was, so no existing upload changes
    category on GitHub code scanning and leaves its old alerts behind."""
    assert profile.sarif_category("asd_ism") is None
    assert "automationDetails" not in _sarif_run("asd_ism", tmp_path)


@pytest.mark.parametrize("name", [name for name in profile.available_profiles() if name != "asd_ism"])
def test_every_other_profile_has_its_own_sarif_category(name, tmp_path):
    """So an ISM run and a run under another standard of the same commit do not replace each
    other: GitHub keeps one upload per tool and category."""
    assert _sarif_run(name, tmp_path)["automationDetails"] == {"id": f"pqscan/{name}/"}


# --------------------------------------------------------------------------------------
# The level of a SARIF result comes from its finding
# --------------------------------------------------------------------------------------

def _levels(tmp_path, *findings, engine=None):
    from pqc_scan.exporters import write_sarif

    path = tmp_path / "out.sarif"
    write_sarif(path, list(findings), {}, engine if engine is not None else RuleEngine("asd_ism"), {})
    return [(item["ruleId"], item["level"]) for item in json.loads(path.read_text())["runs"][0]["results"]]


def _row(score, *labels, service="tls", **extra):
    from pqc_scan.models import HostFinding, Target

    return HostFinding(target=Target(hostname="x.example"), service=service, confidentiality_score=score,
                       rule_findings=list(labels), **extra)


def test_markdown_not_observed_items_do_not_hide_real_findings(tmp_path):
    from pqc_scan.models import HostFinding, Target

    finding = HostFinding(
        target=Target(hostname="notes.example", port=443, protocol="tls"),
        service="tls",
        rule_findings=[
            "certificate_root (not observed: the server sent no root certificate)",
            "tls_signature_not_accepted",
            "key_exchange_not_approved",
            "certificate_validation (not observed: the connection failed)",
            "certificate_validity_too_long",
        ],
    )
    engine, reporter = _reporter([finding], {})
    export(str(tmp_path), "md", [finding], {}, engine, METADATA, reporter)

    row = next(line for line in (tmp_path / "summary.md").read_text().splitlines()
               if "notes.example" in line)
    assert "tls_signature_not_accepted" in row
    assert "key_exchange_not_approved" in row
    assert "certificate_validity_too_long" in row
    assert "not observed" not in row
    assert row.index("tls_signature_not_accepted") < row.index("key_exchange_not_approved")
    assert row.index("key_exchange_not_approved") < row.index("certificate_validity_too_long")


@pytest.mark.parametrize("score", [None, 0, 39, 40, 74, 75, 100])
def test_a_breach_is_an_error_whatever_the_score(tmp_path, score):
    """It used to take the endpoint's level: a TLS 1.2 finding on a row with no score was a note."""
    assert _levels(tmp_path, _row(score, "tls_version_not_approved (ISM-1139)", "expired")) == [
        ("tls_version_not_approved", "error"), ("expired", "error"),
    ]


@pytest.mark.parametrize("score", [None, 0, 100])
def test_what_is_not_a_breach_is_a_warning_whatever_the_score(tmp_path, score):
    labels = ["capability_exceeds_default_negotiation", "symmetric_not_approved_after_2030", "spf_absent (ISM-0574)"]
    assert [level for _, level in _levels(tmp_path, _row(score, *labels))] == ["warning"] * 3


@pytest.mark.parametrize("score", [None, 100])
def test_a_note_and_a_line_that_says_what_was_not_seen_are_notes_whatever_the_score(tmp_path, score):
    labels = [
        "key_exchange_transitional (ISM-1995, informational)", "key_size_below_preferred (informational)",
        "ipsec_integrity_not_approved_after_2030 (ISM-0998, informational): AUTH_HMAC_SHA2_256_128",
        "certificate_validation (not observed: the connection that checks the certificate failed)",
    ]
    assert [level for _, level in _levels(tmp_path, _row(score, *labels))] == ["note"] * 4


def test_breaches_no_band_rule_names_are_errors_from_common_yaml(tmp_path):
    labels = ["ipsec_transform_not_accepted (ISM-0471): AUTH_HMAC_SHA1_96", "no_encryption"]
    assert _levels(tmp_path, _row(0, *labels)) == [("ipsec_transform_not_accepted", "error"), ("no_encryption", "error")]


@pytest.mark.parametrize("name", profile.available_profiles())
def test_every_finding_on_the_sound_bands_list_is_an_error_under_its_own_profile(tmp_path, name):
    from pqc_scan.scoring import Scorer

    engine = RuleEngine(name)
    blockers = Scorer(engine)._sound_band_blockers()
    assert blockers
    assert {level for _, level in _levels(tmp_path, _row(None, *blockers), engine=engine)} == {"error"}


def test_the_levels_are_read_from_common_yaml(tmp_path, monkeypatch):
    import shutil

    target = tmp_path / "rules"
    shutil.copytree(profile.RULES_DIR, target, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(profile, "RULES_DIR", target)
    profile.common.cache_clear()
    try:
        text = (target / "common.yaml").read_text(encoding="utf-8")
        (target / "common.yaml").write_text(
            text.replace('    "finding": "warning"\n', '    "finding": "note"\n')
            .replace('  also_breach: ["ipsec_transform_not_accepted", "no_encryption"]\n', '  also_breach: ["ipsec_transform_not_accepted"]\n'),
            encoding="utf-8",
        )
        profile.common.cache_clear()
        assert _levels(tmp_path, _row(100, "capability_exceeds_default_negotiation", "no_encryption")) == [
            ("capability_exceeds_default_negotiation", "note"), ("no_encryption", "note"),
        ]
        (target / "common.yaml").write_text(text.replace('    "breach": "error"\n', '    "breach": "critical"\n'), encoding="utf-8")
        profile.common.cache_clear()
        with pytest.raises(profile.ProfileError, match=re.escape("sarif.levels.breach: 'critical' is not a SARIF level")):
            _levels(tmp_path, _row(100, "expired"))
    finally:
        profile.common.cache_clear()
