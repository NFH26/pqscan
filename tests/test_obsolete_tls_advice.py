"""A server that speaks nothing newer than TLS 1.1 is told to turn that off before anything else, in
every output, and a TLS 1.2 server that is weak only by its cipher is not."""
import csv
import json

import pytest

from pqc_scan.exporters import write_markdown, write_sarif
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.remediation import actions_for, consolidate
from pqc_scan.reporters import Reporter
from pqc_scan.scoring import Scorer

PROFILES = ("asd_ism", "nca_ncs2")
ADVICE = "Disable TLS 1.0 and 1.1"
METADATA = {"rules_version": "test", "tool_version": "test", "scan_time": "now", "operator": "test"}


def _server(engine, version, cipher="TLS_RSA_WITH_3DES_EDE_CBC_SHA", failure="obsolete_cipher", host="old.example"):
    finding = HostFinding(
        target=Target(hostname=host, port=443), obsolete_tls_only=True, max_supported_tls=version,
        cipher_suite=cipher, validation_failures=[failure],
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    scorer.list_validation_failures(finding)
    return finding


WEAK_CIPHER_ONLY = [
    ("TLS_RSA_WITH_RC4_128_SHA", "broken_stream_cipher"), ("TLS_RSA_WITH_NULL_SHA256", "null_or_export_cipher"),
    ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "obsolete_cipher"),
]


@pytest.mark.parametrize("version", ["SSLv3", "TLSv1", "TLSv1.1"])
@pytest.mark.parametrize("profile", PROFILES)
def test_turning_off_the_old_version_is_the_first_advice(profile, version):
    engine = RuleEngine(profile)
    finding = _server(engine, version)
    actions = actions_for(finding, engine)
    assert actions[0].action.startswith(ADVICE)
    # Post-quantum is still asked for, after it.
    assert finding.pq_readiness in [action.trigger for action in actions[1:]]


@pytest.mark.parametrize("cipher, failure", WEAK_CIPHER_ONLY)
@pytest.mark.parametrize("profile", PROFILES)
def test_a_tls_1_2_server_with_a_weak_cipher_only_is_not_told_to(profile, cipher, failure):
    engine = RuleEngine(profile)
    finding = _server(engine, "TLSv1.2", cipher, failure)
    assert finding.readiness_band == 0 and any(item.startswith(failure) for item in finding.rule_findings)
    assert not any(ADVICE in action.action for action in actions_for(finding, engine))
    reporter = Reporter([finding], {}, profile, engine=engine)
    assert not any("obsolete_tls" in item for item in reporter._html_context()["rows"][0]["findings"])


@pytest.mark.parametrize("profile", PROFILES)
def test_it_leads_the_estate_however_many_hosts_need_something_else(profile):
    engine = RuleEngine(profile)
    others = [
        _server(engine, "TLSv1.2", "TLS_RSA_WITH_RC4_128_SHA", "broken_stream_cipher", f"{n}.example") for n in range(9)
    ]
    first = consolidate([*others, _server(engine, "TLSv1")], engine)[0]
    assert first.action.startswith(ADVICE) and first.hosts == ["old.example:443 (tls)"]


@pytest.mark.parametrize("profile", PROFILES)
def test_every_output_has_the_finding_once_and_the_advice_first(profile, tmp_path, capsys):
    engine = RuleEngine(profile)
    finding = _server(engine, "TLSv1")
    label = "obsolete_tls (TLSv1)"
    # Scored again, as `pqc report` and a second try may do, it is still there once.
    Scorer(engine).calculate_scores(finding, {}, engine)
    assert json.loads(finding.model_dump_json())["rule_findings"].count(label) == 1

    reporter = Reporter([finding], {}, profile, engine=engine, metadata=METADATA)
    context = reporter._html_context()
    assert context["rows"][0]["findings"].count(label) == 1
    assert context["rows"][0]["actions"][0]["action"].startswith(ADVICE)
    assert context["actions"][0]["action"].startswith(ADVICE)

    reporter.write_csv(str(tmp_path / "out.csv"))
    [row] = csv.DictReader((tmp_path / "out.csv").open())
    assert row["Findings"].count("obsolete_tls") == 1

    write_sarif(tmp_path / "out.sarif", [finding], {}, engine, METADATA)
    results = json.loads((tmp_path / "out.sarif").read_text())["runs"][0]["results"]
    assert [item["level"] for item in results if item["ruleId"] == "obsolete_tls"] == ["error"]

    write_markdown(tmp_path / "out.md", [finding], {}, engine, METADATA)
    text = (tmp_path / "out.md").read_text(encoding="utf-8")
    assert text.count(label) == 1 and f"1. **{ADVICE}" in text

    Reporter([finding], {}, profile, engine=engine, simple=True).write_terminal()
    assert ADVICE in " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize("profile", PROFILES)
def test_no_score_and_no_band_moves(profile):
    """What the TLS 1.0 sample of the golden file scored before the finding was listed."""
    finding = _server(RuleEngine(profile), "TLSv1")
    assert (finding.confidentiality_score, finding.authentication_score, finding.readiness_band) == (100, 40, 0)
    assert Scorer(RuleEngine(profile)).breaches(finding).count("obsolete_tls (TLSv1)") == 1


def test_a_scan_saved_by_an_older_version_still_shows_it_once():
    finding = HostFinding(target=Target(hostname="old.example", port=443), obsolete_tls_only=True,
                          max_supported_tls="TLSv1", rule_findings=["obsolete_cipher"])
    rows = Reporter([finding], {}, "asd_ism", engine=RuleEngine("asd_ism"))._html_context()["rows"]
    assert rows[0]["findings"] == ["obsolete_tls (TLSv1)", "obsolete_cipher"]
