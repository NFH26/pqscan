"""Export formats: one registry, one writer each."""
import json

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


def test_a_not_observed_line_is_a_sarif_note_whatever_the_score(tmp_path):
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

