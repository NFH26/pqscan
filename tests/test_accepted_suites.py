"""The suites a server still accepts beside the one it picks: which finding each raises, what
it costs, and the advice that names them."""
import pytest

from pqc_scan import profile
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.remediation import actions_for, consolidate
from pqc_scan.reporters import Reporter
from pqc_scan.scoring import Scorer

WEAK = "unapproved_cipher_accepted"
OUTSIDE = "accepted_cipher_not_aes_gcm"
CBC = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
GCM = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
TRIPLE_DES = "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
RC4 = "TLS_RSA_WITH_RC4_128_SHA"


def _row(name="asd_ism", accepts=(), group="secp384r1", level=None, host="x.example", **values) -> HostFinding:
    engine = RuleEngine(name)
    finding = HostFinding(**{
        "target": Target(hostname=host, classification=level), "service": "tls", "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384", "negotiated_group": group,
        "pq_status": "not_supported" if group == "secp384r1" else "supported",
        "accepted_cipher_suites": list(accepts), **values,
    })
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def _lines(finding, key):
    return [item for item in finding.rule_findings if item.startswith(key)]


def _advice(finding, key, name="asd_ism"):
    return next(item for item in actions_for(finding, RuleEngine(name)) if item.trigger.startswith(key))


# --------------------------------------------------------------------------------------
# AES-CBC under the ISM (ISM-1369)
# --------------------------------------------------------------------------------------

def test_an_accepted_cbc_suite_is_its_own_finding_and_cites_its_own_control():
    finding = _row(accepts=[GCM, CBC, TRIPLE_DES])
    assert _lines(finding, OUTSIDE) == [f"{OUTSIDE} (ISM-1369): {CBC}"]
    assert _lines(finding, WEAK) == [f"{WEAK} (ISM-0471): 1 suite(s)"]      # 3DES is counted once


def test_aes_gcm_suites_raise_nothing():
    finding = _row(accepts=[GCM, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"])
    assert not _lines(finding, OUTSIDE) and not _lines(finding, WEAK)


@pytest.mark.parametrize("picked", [CBC, "ECDHE-RSA-AES128-SHA"])
def test_the_suite_the_server_picks_is_not_charged_a_second_time(picked):
    finding = _row(accepts=[CBC], tls_version="TLSv1.2", cipher_suite=picked)
    assert _lines(finding, "cipher_not_aes_gcm") and not _lines(finding, OUTSIDE)


@pytest.mark.parametrize(("group", "supported", "score", "band"), [
    ("secp384r1", [], (100, 100), (2, 1)),                      # the score was at the cap already
    ("x25519", ["X25519MLKEM768"], (80, 100), (3, 3)),
    ("X25519MLKEM768", [], (25, 45), (4, 4)),
    ("MLKEM1024", [], (0, 20), (5, 5)),
])
def test_what_an_accepted_cbc_suite_costs_by_key_exchange(group, supported, score, band):
    rows = [_row(accepts=accepts, group=group, groups_supported=[group, *supported]) for accepts in ([GCM], [GCM, CBC])]
    assert tuple(row.confidentiality_score for row in rows) == score
    assert tuple(row.readiness_band for row in rows) == band


def test_it_is_rated_like_the_finding_for_the_picked_suite():
    weights = RuleEngine("asd_ism").scoring["confidentiality"]["protocol"]
    assert weights[OUTSIDE] == weights["cipher_not_aes_gcm"]
    advice = RuleEngine("asd_ism").rules["remediation"]["findings"]
    assert advice[OUTSIDE]["priority"] == advice["cipher_not_aes_gcm"]["priority"]


@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_ncs2_does_not_have_the_finding(level):
    finding = _row("nca_ncs2", accepts=[CBC, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"], level=level)
    assert not _lines(finding, OUTSIDE)
    # The exact list decides: SHA-1 is on no list, and CBC with SHA-256 is on the basic one.
    assert _lines(finding, WEAK) == [f"{WEAK} (NCS2-4-3-2-2): {1 if level == 'basic' else 2} suite(s)"]


def test_a_profile_with_both_checks_needs_the_weight():
    engine = RuleEngine("asd_ism")
    protocol = {k: v for k, v in engine.scoring["confidentiality"]["protocol"].items() if k != OUTSIDE}
    scoring = {**engine.scoring, "confidentiality": {**engine.scoring["confidentiality"], "protocol": protocol}}
    assert any(OUTSIDE in problem for problem in profile._semantic_problems(engine.rules, scoring))


# --------------------------------------------------------------------------------------
# The advice names the suites
# --------------------------------------------------------------------------------------

def test_the_advice_names_the_suites_the_finding_counts():
    finding = _row(accepts=[GCM, CBC, TRIPLE_DES, RC4])
    assert _advice(finding, WEAK).action.startswith(f"Remove {TRIPLE_DES}, {RC4} from the TLS cipher list")
    assert _advice(finding, OUTSIDE).action.startswith(f"Remove {CBC} from the TLS cipher list")


def test_hosts_with_different_suites_share_one_action_that_names_them_all():
    rows = [_row(accepts=[TRIPLE_DES], host="a.example"), _row(accepts=[RC4], host="b.example")]
    shared = [item for item in consolidate(rows, RuleEngine("asd_ism")) if item.trigger.startswith(WEAK)]
    assert len(shared) == 1 and len(shared[0].hosts) == 2
    assert f"{TRIPLE_DES}, {RC4}" in shared[0].action


def test_two_findings_with_the_same_wording_keep_their_own_suites():
    findings = RuleEngine("asd_ism").rules["remediation"]["findings"]
    assert findings[WEAK]["action"] == findings[OUTSIDE]["action"]
    rows = [_row(accepts=[GCM, CBC, TRIPLE_DES], host="a.example"), _row(accepts=[GCM, CBC], host="b.example")]
    named = {
        item.trigger.split(" ")[0].rstrip(":"): (item.suites, len(item.hosts))
        for item in consolidate(rows, RuleEngine("asd_ism")) if item.template
    }
    assert named == {WEAK: ([TRIPLE_DES], 1), OUTSIDE: ([CBC], 2)}


def test_a_long_list_is_cut_in_a_table_and_whole_in_a_report():
    many = [TRIPLE_DES, RC4, "TLS_RSA_WITH_RC4_128_MD5", "TLS_RSA_WITH_DES_CBC_SHA", "TLS_RSA_WITH_NULL_SHA"]
    advice = _advice(_row(accepts=many), WEAK)
    assert all(name in advice.action for name in many)
    assert " and 2 more from" in advice.brief and "{" not in advice.brief + advice.action


def test_advice_for_a_finding_whose_suites_are_not_recorded_still_reads_as_a_sentence():
    finding = HostFinding(target=Target(hostname="t"), rule_findings=[f"{WEAK} (ISM-0471): 1 suite(s)"])
    assert _advice(finding, WEAK).action.startswith("Remove the cipher suites this finding counts from")


def test_a_placeholder_the_engine_cannot_fill_stops_the_load():
    rules = RuleEngine("asd_ism").rules
    for key, text in (("expired", "Remove {suites}."), (WEAK, "Remove {names}.")):
        findings = {**rules["remediation"]["findings"]}
        findings[key] = {**findings[key], "action": text}
        changed = {**rules, "remediation": {**rules["remediation"], "findings": findings}}
        assert any(f"remediation.findings.{key}" in item for item in profile._semantic_problems(changed, RuleEngine("asd_ism").scoring))


def test_forward_secrecy_advice_allows_dhe_at_the_profiles_own_sizes():
    engine = RuleEngine("asd_ism")
    sizes = [str(engine.at(level).minimum_key_bits("DH", "leaf")) for level in ("OS", "S", "TS")]
    assert sizes == ["2048", "3072", "3072"]
    findings = engine.rules["remediation"]["findings"]
    for key in ("no_forward_secrecy", WEAK, OUTSIDE):
        text = findings[key]["action"]
        assert "ECDHE" in text and "DHE at 2048 bits or more (3072 at SECRET and TOP SECRET)" in text
        # The controls that set the sizes, which ISM-1372 does not.
        assert "ISM-0472" in findings[key]["why"] and "ISM-1759" in findings[key]["why"]
    assert findings[WEAK]["action"] == findings[OUTSIDE]["action"]


# --------------------------------------------------------------------------------------
# Advice that leads
# --------------------------------------------------------------------------------------

def _estate(cleartext: bool) -> list[HostFinding]:
    rows = [
        _row(accepts=[TRIPLE_DES, CBC], host=f"h{number}.example", tls_version="TLSv1.2",
             cipher_suite="TLS_RSA_WITH_AES_128_CBC_SHA") for number in range(3)
    ]
    if cleartext:
        rows.append(HostFinding(target=Target(hostname="ftp.example", port=21, protocol="starttls:ftp"), service="tls",
                                pq_readiness="classical_only", rule_findings=["no_tls_offered (ISM-1139)"]))
    return rows


def test_turn_on_tls_leads_with_one_host_and_hides_nothing(capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "220")
    engine = RuleEngine("asd_ism")
    without, advice = (consolidate(_estate(cleartext), engine) for cleartext in (False, True))
    assert advice[0].action.startswith("Turn on TLS") and len(advice[0].hosts) == 1
    assert [item.action for item in advice[1:]] == [item.action for item in without]

    Reporter(_estate(True), {}, "asd_ism", engine=engine).write_terminal()
    table = capsys.readouterr().out.split("Recommendations")[1]
    for item in advice[:6]:
        assert item.brief[:40] in table


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
def test_only_turn_on_tls_and_turn_off_old_tls_lead(name):
    findings = RuleEngine(name).rules["remediation"]["findings"]
    assert {key for key, entry in findings.items() if entry.get("leads")} == {"no_tls_offered", "obsolete_tls"}
