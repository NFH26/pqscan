"""The suites a server still accepts beside the one it picks: which finding each raises, what
it costs, and the advice that names them."""
from pqc_scan import profile
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.remediation import actions_for, consolidate
from pqc_scan.reporters import Reporter
from pqc_scan.scoring import Scorer

WEAK = "unapproved_cipher_accepted"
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


def _advice(finding, key, name="asd_ism"):
    return next(item for item in actions_for(finding, RuleEngine(name)) if item.trigger.startswith(key))


# --------------------------------------------------------------------------------------
# The advice names the suites
# --------------------------------------------------------------------------------------

def test_the_advice_names_the_suites_the_finding_counts():
    finding = _row(accepts=[GCM, CBC, TRIPLE_DES, RC4])
    assert _advice(finding, WEAK).action.startswith(f"Remove {TRIPLE_DES}, {RC4} from the TLS cipher list")


def test_hosts_with_different_suites_share_one_action_that_names_them_all():
    rows = [_row(accepts=[TRIPLE_DES], host="a.example"), _row(accepts=[RC4], host="b.example")]
    shared = [item for item in consolidate(rows, RuleEngine("asd_ism")) if item.trigger.startswith(WEAK)]
    assert len(shared) == 1 and len(shared[0].hosts) == 2
    assert f"{TRIPLE_DES}, {RC4}" in shared[0].action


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
    for key in ("no_forward_secrecy", WEAK):
        text = engine.rules["remediation"]["findings"][key]["action"]
        assert "ECDHE" in text and "DHE at 2048 bits or more (3072 at SECRET and TOP SECRET)" in text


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


def test_nothing_leads_under_ncs2():
    assert not any(entry.get("leads") for entry in RuleEngine("nca_ncs2").rules["remediation"]["findings"].values())
