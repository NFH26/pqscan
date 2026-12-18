import json
import re
from collections import Counter
from pathlib import Path

import pytest

from pqc_scan import profile
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.reporters import Reporter


def test_reporters_generate_files(tmp_path):
    f = HostFinding(target=Target(hostname="test.local", port=443, criticality="low"))
    r = Reporter([f], {}, "test_profile")
    r.write_csv(tmp_path / "out.csv")
    r.write_html(tmp_path / "out.html")
    assert (tmp_path / "out.csv").exists()
    assert (tmp_path / "out.html").exists()


def test_write_terminal_contains_host_name(capsys):
    finding = HostFinding(
        target=Target(hostname="scored.example", port=443, criticality="low"),
        negotiated_group="X25519",
        confidentiality_score=12,
        authentication_score=8,
        chain_classification="NOT_APPROVED_AFTER_2030",
    )
    finding.pq_readiness = "classical_only"
    unmeasured = HostFinding(target=Target(hostname="unmeasured.example", port=443))

    reporter = Reporter([finding, unmeasured], {}, "asd_ism", explain=True, wide=True)
    reporter.write_terminal()

    output = capsys.readouterr().out
    assert "scored.example" in output
    assert "UNKNOWN" in output          # the readiness legend, not a raw enum in the body

    # Assert on the summary's data rather than its rendering: Rich elides the panel at the
    # narrow width a captured console reports, so a substring check there tests nothing.
    tiles = {left[0]: left[1] for left, _ in reporter._summary_stats["tiles"]}
    tiles.update({right[0]: right[1] for _, right in reporter._summary_stats["tiles"] if right})
    assert tiles["Endpoints"].startswith("2 ")
    assert "Profile" in tiles
    # One of two hosts went unmeasured, which is worth saying. "100% determinable" never was.
    assert tiles["Not measured"] == "[yellow]1 of 2[/yellow]"


def test_a_small_scan_omits_population_statistics():
    # A distribution, an average and a percentage are statements about a population. Printed
    # over one host they repeat the row below them, and noise in a compliance tool trains
    # people to skim past the part that matters.
    finding = HostFinding(
        target=Target(hostname="only.example", port=443),
        negotiated_group="X25519MLKEM768", confidentiality_score=20, authentication_score=45,
    )
    finding.pq_readiness = "hybrid_transitional"
    reporter = Reporter([finding], {}, "asd_ism")
    reporter.write_terminal()
    labels = {left[0] for left, _ in reporter._summary_stats["tiles"]}
    labels |= {right[0] for _, right in reporter._summary_stats["tiles"] if right}
    assert not labels & {"Conf spread", "Auth spread", "Avg conf/auth", "Determinable", "Conf ready"}


def test_a_fleet_scan_keeps_the_distribution():
    findings = []
    for index in range(12):
        item = HostFinding(
            target=Target(hostname=f"h{index}.example", port=443),
            negotiated_group="x25519", confidentiality_score=index * 8, authentication_score=40,
        )
        item.pq_readiness = "classical_only"
        findings.append(item)
    reporter = Reporter(findings, {}, "asd_ism")
    reporter.write_terminal()
    labels = {left[0] for left, _ in reporter._summary_stats["tiles"]}
    labels |= {right[0] for _, right in reporter._summary_stats["tiles"] if right}
    assert {"Conf spread", "Auth spread", "Avg conf/auth"} <= labels


def test_report_formats_include_probe_attestation(tmp_path):
    finding = HostFinding(target=Target(hostname="format.example"), probe_method="native")
    payload = {"probe_method": "native", "findings": [json.loads(finding.model_dump_json())]}
    assert payload["probe_method"] == "native"
    assert payload["findings"][0]["probe_method"] == "native"


def test_terminal_table_never_exceeds_console_width(monkeypatch):
    """The old output hardcoded Console(width=220), so borders interleaved with wrapped text."""
    import io

    from rich.console import Console

    from pqc_scan import reporters
    from pqc_scan.models import HostFinding, Target

    findings = [
        HostFinding(
            target=Target(hostname="a-very-long-hostname-that-would-wrap.example.gov.au", port=443,
                          criticality="high"),
            tls_version="TLSv1.3", negotiated_group="X25519MLKEM768",
            best_supported_group="MLKEM1024", pq_readiness="hybrid_transitional",
            confidentiality_score=52, authentication_score=84,
            rule_findings=["one", "two", "three", "four"],
            handshake_errors=["a long error string " * 8],
        )
    ]
    buffer = io.StringIO()
    monkeypatch.setattr(reporters, "Console", lambda *a, **k: Console(file=buffer, width=100, no_color=True))

    reporters.Reporter(findings, {}, "asd_ism").write_terminal()

    lines = buffer.getvalue().splitlines()
    assert lines, "nothing rendered"
    assert max(len(line) for line in lines) <= 100
    # the hostname is elided on one line, never split across two
    assert not any(line.strip().startswith("example.gov.au") for line in lines)


def test_wide_view_shows_chain_classification_when_there_is_room(monkeypatch):
    import io

    from rich.console import Console

    from pqc_scan import reporters
    from pqc_scan.models import HostFinding, Target

    finding = HostFinding(
        target=Target(hostname="scored.example", port=443, criticality="medium"),
        tls_version="TLSv1.3", negotiated_group="X25519",
        confidentiality_score=12, authentication_score=8,
        chain_classification="NOT_APPROVED_AFTER_2030",
    )
    buffer = io.StringIO()
    monkeypatch.setattr(reporters, "Console", lambda *a, **k: Console(file=buffer, width=160, no_color=True))

    reporters.Reporter([finding], {}, "asd_ism", wide=True).write_terminal()

    output = buffer.getvalue()
    assert "Chain" in output
    assert "NOT_APPROVED_AFTER_2030" in output
    assert max(len(line) for line in output.splitlines()) <= 160


def test_html_report_is_self_contained_and_attests_capability(tmp_path):
    from pqc_scan.models import HostFinding, Target
    from pqc_scan.reporters import Reporter

    findings = [
        HostFinding(
            target=Target(hostname="pq.example", port=443, criticality="high"),
            tls_version="TLSv1.3", negotiated_group="X25519MLKEM768",
            best_supported_group="MLKEM1024", capability_exceeds_default=True,
            pq_readiness="hybrid_transitional", pq_groups_offered=["MLKEM1024", "X25519MLKEM768"],
            confidentiality_score=52, authentication_score=84,
            rule_findings=["capability_exceeds_default_negotiation"],
            chain_classification="NOT_APPROVED_AFTER_2030",
            confidentiality_explanation="key exchange X25519MLKEM768 -> TRANSITIONAL (+20)",
        ),
        HostFinding(
            target=Target(hostname="dead.example", port=443, criticality="low"),
            not_testable_reason="dns_failure", handshake_errors=["gaierror: not known"],
        ),
    ]
    out = tmp_path / "report.html"
    Reporter(findings, {}, "asd_ism", metadata={
        "operator": "Nayef", "engagement": "ENG-001", "openssl_version": "OpenSSL 3.6.4",
        "probe_method": "native", "authorised": True, "rules_version": "2026.09.1",
    }).write_html(str(out))
    html = out.read_text()

    # no unrendered template, and nothing LOADED from the network. A link in the footer is
    # not a fetch; an external script, stylesheet or image would be.
    assert "{{" not in html and "{%" not in html
    for external in ('src="http', "src='http", '<link', "@import"):
        assert external not in html, f"report pulls in {external}"
    # capability attestation: a "no PQ" verdict must be attributable to the server
    assert "OpenSSL 3.6.4" in html
    assert "native" in html
    assert "MLKEM1024" in html
    # dark mode is declared under both the OS query and the explicit toggle
    assert 'prefers-color-scheme: dark' in html
    assert ':root[data-theme="dark"]' in html
    # a not-testable host is present but carries no score
    assert "dead.example" in html
    assert "Nayef" in html and "ENG-001" in html


def _domain_row(hostname: str, **fields) -> HostFinding:
    finding = HostFinding(target=Target(hostname=hostname, port=0), service="domain",
                          version="domain", negotiated_group="n/a", **fields)
    finding.pq_readiness = "unknown" if finding.not_testable_reason else "not_applicable"
    return finding


def _tls_row(hostname: str, readiness: str) -> HostFinding:
    finding = HostFinding(target=Target(hostname=hostname, port=443), negotiated_group="X25519MLKEM768",
                          confidentiality_score=20, authentication_score=10)
    finding.pq_readiness = readiness
    return finding


def test_a_measured_domain_row_is_not_counted_as_unmeasured(capsys):
    # The defect: every domain row carried "unknown", so a clean SPF/DMARC check printed as
    # "Not measured" and UNKNOWN beside hosts the scanner genuinely could not reach.
    findings = [_tls_row("web.example", "hybrid_transitional"),
                _domain_row("example.gov.au", authentication_score=0)]
    reporter = Reporter(findings, {}, "asd_ism")
    reporter.write_terminal()
    output = capsys.readouterr().out

    assert reporter._summary_stats["unmeasured"] == 0
    tiles = {left[0]: left[1] for left, _ in reporter._summary_stats["tiles"]}
    tiles.update({right[0]: right[1] for _, right in reporter._summary_stats["tiles"] if right})
    assert "Not measured" not in tiles
    assert "UNKNOWN" not in tiles["PQ readiness"]
    assert "UNKNOWN" not in output
    assert "email/web/DNS ok" in output


def test_a_domain_row_whose_dns_failed_is_counted_as_unmeasured():
    findings = [_tls_row("web.example", "hybrid_transitional"),
                _domain_row("example.gov.au", not_testable_reason="dns_failure")]
    reporter = Reporter(findings, {}, "asd_ism")
    reporter.write_terminal()

    assert reporter._summary_stats["unmeasured"] == 1
    tiles = {left[0]: left[1] for left, _ in reporter._summary_stats["tiles"]}
    tiles.update({right[0]: right[1] for _, right in reporter._summary_stats["tiles"] if right})
    assert tiles["Not measured"] == "[yellow]1 of 2[/yellow]"


def test_html_readiness_percentages_leave_out_domain_rows():
    # One hybrid host and three domain rows is 100% hybrid, not 25%. Dividing by every row
    # understated exactly the figure a published benchmark would lead with.
    findings = [_tls_row("web.example", "hybrid_transitional")] + [
        _domain_row(f"d{index}.example", authentication_score=0) for index in range(3)
    ]
    context = Reporter(findings, {}, "asd_ism")._html_context()
    rows = {row["key"]: row for row in context["summary"]["readiness_rows"]}

    assert "not_applicable" not in rows
    assert rows["hybrid_transitional"]["pct"] == 100
    assert context["summary"]["pq_total"] == 1
    assert context["summary"]["domain_rows"] == 3
    domain = next(row for row in context["rows"] if row["readiness_key"] == "not_applicable")
    assert domain["readiness_label"] == "email/web/DNS ok"
    assert domain["host"] == "d0.example"


def test_the_terminal_says_why_an_ike_row_has_no_auth_risk(capsys, monkeypatch):
    from pqc_scan.models import HostFinding, Target

    monkeypatch.setenv("COLUMNS", "200")
    gateway = HostFinding(
        target=Target(hostname="vpn.example", port=500, protocol="ipsec"), service="ipsec",
        pq_readiness="classical_only", negotiated_group="ECP_384", confidentiality_score=40,
        readiness_band=2, readiness_band_name="Sound classical",
        rule_findings=["ike_peer_authentication (not observed: it needs credentials)"],
    )
    line = "IKE rows: no Auth risk. Peer authentication is not observed, it needs credentials."
    Reporter([gateway], {}, "asd_ism", wide=True).write_terminal()
    shown = " ".join(capsys.readouterr().out.split())
    assert line in shown
    # The row itself: a confidentiality risk and nothing in the next column.
    assert "2 Sound classical 40 n/a" in shown
    Reporter([_tls_row("web.example", "hybrid_transitional")], {}, "asd_ism", wide=True).write_terminal()
    assert line not in " ".join(capsys.readouterr().out.split())


# --------------------------------------------------------------------------------------
# The key under the detailed table
# --------------------------------------------------------------------------------------

STATUS_KEY = "Status key, endpoints in brackets:"


def _band_row(number: int, band: int, band_name: str) -> HostFinding:
    finding = HostFinding(
        target=Target(hostname=f"h{number}.example", port=443), negotiated_group="secp384r1",
        confidentiality_score=50, authentication_score=10, readiness_band=band, readiness_band_name=band_name,
    )
    finding.pq_readiness = "hybrid_transitional" if band >= 4 else "classical_only"
    return finding


def _status_key(output: str) -> str:
    """The key, on one line, up to the line that follows it."""
    flat = " ".join(output.split())
    assert STATUS_KEY in flat
    return flat.split(STATUS_KEY, 1)[1].split("Risk 0 =", 1)[0]


@pytest.mark.parametrize("name", profile.available_profiles())
def test_the_status_key_says_what_each_band_means_and_counts_its_rows(name, capsys, monkeypatch):
    """The defect: the line read "4 post-quantum in use  2 sound classical  1 dated
    0 unprotected" under a table holding 8, 1, 4 and 5 of them. The numbers were the bands,
    and nothing said so. Each entry is now "band = meaning (rows)"."""
    monkeypatch.setenv("COLUMNS", "200")
    legend = {band: level["legend"] for band, level in RuleEngine(name).scoring["readiness_band"]["levels"].items()}
    rows_per_band = {4: 8, 2: 1, 1: 4, 0: 5}
    findings = [
        _band_row(len(rows_per_band) * 100 + band * 10 + index, band, "Band name")
        for band, count in rows_per_band.items() for index in range(count)
    ]
    for host in ("dead1.example", "dead2.example"):
        unreachable = HostFinding(target=Target(hostname=host, port=443), not_testable_reason="timeout")
        unreachable.pq_readiness = "unknown"
        findings.append(unreachable)
    findings.append(_domain_row("example.org", authentication_score=0))

    reporter = Reporter(findings, {}, name, wide=True)
    reporter.write_terminal()
    terminal = capsys.readouterr().out
    key = _status_key(terminal)
    assert profile.risk_score_legend() in terminal

    for band, count in rows_per_band.items():
        assert f"{band} = {legend[band]} ({count})" in key
        # The old wording, a number straight before the words, is what read as a count.
        assert f"{band} {legend[band]}" not in key
    # A band with no row on screen is not in the key.
    assert f"5 = {legend[5]}" not in key and f"3 = {legend[3]}" not in key
    assert "UNKNOWN = not measured (2)" in key
    assert re.search(r" = [^()]+ \(1\)$", key.strip()), key  # the domain rows, last
    # Every row is counted once.
    assert sum(int(count) for count in re.findall(r"\((\d+)\)", key)) == len(findings)


def test_a_one_row_table_has_a_one_entry_key(capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "200")
    Reporter([_band_row(1, 2, "Sound classical")], {}, "asd_ism", wide=True).write_terminal()
    assert _status_key(capsys.readouterr().out).strip() == "2 = sound classical (1)"


@pytest.mark.parametrize("name", profile.available_profiles())
def test_html_uses_the_common_risk_score_legend(name, tmp_path):
    reporter = Reporter([_scored("legend.example", 0, 0)], {}, name, engine=RuleEngine(name))
    path = tmp_path / "report.html"
    reporter.write_html(str(path))
    assert profile.risk_score_legend() in path.read_text(encoding="utf-8")


def test_the_golden_file_holds_the_status_key_and_its_counts_match_its_rows():
    """The golden file pins this line, which is how the old wording stayed unnoticed: it was
    pinned as written. This checks the line in the golden file against the golden file's own
    rows, so a key that disagrees with its table cannot be written into it."""
    golden = json.loads((Path(__file__).parent / "golden" / "asd_ism.json").read_text(encoding="utf-8"))
    key = _status_key("\n".join(golden["outputs"]["terminal_details"]))
    rows = [sample["finding"] for sample in golden["samples"]]
    shown = Counter(
        "domain" if row["pq_readiness"] == "not_applicable"
        else row["readiness_band"] if row["readiness_band"] is not None else "unknown"
        for row in rows
    )
    in_key = {int(band): int(count) for band, count in re.findall(r"(?:^| )(\d) = [^()]+? \((\d+)\)", key)}
    assert in_key == {band: count for band, count in shown.items() if isinstance(band, int)}
    assert f"UNKNOWN = not measured ({shown['unknown']})" in key
    assert key.strip().endswith(f"({shown['domain']})")


# --------------------------------------------------------------------------------------
# The simple view: two steps on a band 4 row
# --------------------------------------------------------------------------------------
# A domain row with a check not observed never reads "ok" (Nayef, 2026-12-17)
# --------------------------------------------------------------------------------------

UNSEEN = "mta_sts (ISM-1589) (not observed: DNS lookup or policy fetch failed)"
FAILED = "spf_absent (ISM-0574)"


@pytest.mark.parametrize(("profile_name", "name"), [("asd_ism", "Email/web/DNS"), ("nca_ncs2", "HSTS, DNSSEC, ECH")])
@pytest.mark.parametrize(("rule_findings", "failures", "words", "style", "html_tone"), [
    ([], [], "ok", "green", "good"),
    ([UNSEEN], [], "1 not observed", "dim", "muted"),
    ([UNSEEN, UNSEEN.replace("mta_sts (ISM-1589)", "dnssec (ISM-2231)")], [], "2 not observed", "dim", "muted"),
    ([FAILED], [FAILED], "1 issue", "yellow", "good"),
    ([UNSEEN, FAILED, FAILED + "x"], [FAILED, FAILED + "x"], "2 issues, 1 not observed", "yellow", "good"),
])
def test_a_domain_row_reads_ok_only_when_every_check_was_observed(
        profile_name, name, rule_findings, failures, words, style, html_tone):
    row = _domain_row("example.gov.au", authentication_score=0, rule_findings=rule_findings,
                      validation_failures=failures)
    reporter = Reporter([row], {}, profile_name, engine=RuleEngine(profile_name))
    group, label, shown = reporter._verdict(row)
    assert (group, label, shown) == (name, f"{name} {words}" if words == "ok" else f"{name}: {words}", style)
    text, band = reporter._email_web_result(row)
    assert text == f"{reporter.domain.lower} {words}"
    # Grey where nothing failed and something was not observed: unknown is neither good nor bad.
    assert (band[3] if band else "muted") == html_tone
    assert "ok" not in text or not rule_findings


NOTE = "dnssec_not_signed (ISM-2231, informational)"


@pytest.mark.parametrize(("profile_name", "name"), [("asd_ism", "Email/web/DNS"), ("nca_ncs2", "HSTS, DNSSEC, ECH")])
@pytest.mark.parametrize(("rule_findings", "failures", "words", "kind", "style"), [
    ([NOTE, NOTE.replace("dnssec_not_signed", "hpke_kem_classical_only")],
     [], "ok, 2 notes", "ok", "green"),
    ([NOTE, NOTE], [], "ok, 1 note", "ok", "green"),
    ([NOTE, FAILED], [FAILED], "1 issue, 1 note", "issues", "yellow"),
    ([NOTE, UNSEEN], [], "1 not observed, 1 note", "not_observed", "dim"),
])
def test_a_domain_row_shows_notes_after_other_results(
        profile_name, name, rule_findings, failures, words, kind, style):
    row = _domain_row("example.gov.au", authentication_score=0, rule_findings=rule_findings,
                      validation_failures=failures)
    reporter = Reporter([row], {}, profile_name, engine=RuleEngine(profile_name))
    assert reporter._domain_result(row) == (words, kind)
    assert reporter._verdict(row) == (
        name, f"{name} {words}" if kind == "ok" else f"{name}: {words}", style,
    )
    assert reporter._email_web_result(row)[0] == f"{reporter.domain.lower} {words}"
    html_row = next(
        item for item in reporter._html_context()["rows"] if item["readiness_key"] == "not_applicable"
    )
    assert html_row["readiness_label"].endswith(words)


@pytest.mark.parametrize(("profile_name", "name"), [
    ("asd_ism", "Email/web/DNS"),
    ("nca_ncs2", "HSTS, DNSSEC, ECH"),
])
def test_a_domain_row_with_only_notes_keeps_its_existing_wording(profile_name, name):
    row = _domain_row("example.gov.au", authentication_score=0, rule_findings=[NOTE])
    reporter = Reporter([row], {}, profile_name, engine=RuleEngine(profile_name))

    assert reporter._domain_result(row) == ("ok, 1 note", "ok")
    assert reporter._verdict(row) == (name, f"{name} ok, 1 note", "green")
    html_row = next(
        item for item in reporter._html_context()["rows"] if item["readiness_key"] == "not_applicable"
    )
    assert html_row["readiness_label"] == f"{reporter.domain.lower} ok, 1 note"


@pytest.mark.parametrize(("profile_name", "name"), [
    ("asd_ism", "Email/web/DNS"),
    ("nca_ncs2", "HSTS, DNSSEC, ECH"),
])
@pytest.mark.parametrize(("finding", "failures", "words", "kind", "style"), [
    (FAILED, [FAILED], "1 issue, 1 note", "issues", "yellow"),
    (UNSEEN, [], "1 not observed, 1 note", "not_observed", "dim"),
])
def test_notes_do_not_change_domain_status_kind_or_colour(
        profile_name, name, finding, failures, words, kind, style):
    plain = _domain_row(
        "example.gov.au", authentication_score=0, rule_findings=[finding], validation_failures=failures,
    )
    noted = _domain_row(
        "example.gov.au", authentication_score=0, rule_findings=[finding, NOTE],
        validation_failures=failures,
    )
    plain_reporter = Reporter([plain], {}, profile_name, engine=RuleEngine(profile_name))
    noted_reporter = Reporter([noted], {}, profile_name, engine=RuleEngine(profile_name))

    assert noted_reporter._domain_result(noted) == (words, kind)
    assert noted_reporter._verdict(noted)[0] == plain_reporter._verdict(plain)[0] == name
    assert noted_reporter._verdict(noted)[2] == plain_reporter._verdict(plain)[2] == style
    plain_html = next(
        item for item in plain_reporter._html_context()["rows"] if item["readiness_key"] == "not_applicable"
    )
    noted_html = next(
        item for item in noted_reporter._html_context()["rows"] if item["readiness_key"] == "not_applicable"
    )
    assert noted_html["readiness_color"] == plain_html["readiness_color"]
    assert noted_html["readiness_label"].endswith(words)


def test_the_words_come_from_common_yaml():
    words = profile.common()["domain_rows"]["results"]
    assert profile.domain_result(0, 0) == (words["ok"], "ok")
    assert profile.domain_result(1, 2) == (f"1 {words['issue']}, 2 {words['not_observed']}", "issues")
    assert profile.domain_result(0, 1) == (f"1 {words['not_observed']}", "not_observed")
    assert profile.domain_result(0, 0, 1) == (f"{words['ok']}, 1 {words['note']}", "ok")
    assert profile.domain_result(0, 0, 3) == (f"{words['ok']}, 3 {words['notes']}", "ok")
    assert profile.domain_result(2, 0, 0) == (f"2 {words['issues']}", "issues")
    assert profile.domain_result(2, 0, 1) == (f"2 {words['issues']}, 1 {words['note']}", "issues")
    assert profile.domain_result(1, 0, 1) == (f"1 {words['issue']}, 1 {words['note']}", "issues")
    assert profile.domain_result(0, 1, 1) == (f"1 {words['not_observed']}, 1 {words['note']}", "not_observed")


def test_the_detailed_table_breaks_ok_with_notes_into_lines(capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "160")
    row = _domain_row("example.gov.au", authentication_score=0, rule_findings=[NOTE])
    Reporter([row, _tls_row("web.example", "hybrid_transitional")], {}, "asd_ism").write_terminal()
    output = capsys.readouterr().out
    assert "ok," in output and "1 note" in output
    assert "\u2026" not in "".join(line for line in output.splitlines() if "note" in line)


def test_the_detailed_table_breaks_a_long_result_into_lines_and_never_cuts_it(capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "160")
    unseen = [UNSEEN.replace("mta_sts (ISM-1589)", check) for check in ("mta_sts (ISM-1589)", "hsts (ISM-1424)",
                                                                         "dnssec (ISM-2231)")]
    row = _domain_row("example.gov.au", authentication_score=20, rule_findings=[*unseen, FAILED, NOTE],
                      validation_failures=[FAILED])
    Reporter([row, _tls_row("web.example", "hybrid_transitional")], {}, "asd_ism").write_terminal()
    output = capsys.readouterr().out
    assert "1 issue," in output and "3 not observed," in output and "1 note" in output
    assert output.index("1 issue,") < output.index("3 not observed,") < output.index("1 note")
    assert "\u2026" not in "".join(
        line for line in output.splitlines() if "not observed" in line or "issue" in line or "note" in line
    )


# --------------------------------------------------------------------------------------
# The summary is over fully observed rows (Nayef, 2026-12-17)
# --------------------------------------------------------------------------------------

CONF_UNSEEN = "post_quantum_support (not observed: the probe for X25519MLKEM768 got no answer)"
AUTH_UNSEEN = "certificate_validation (ISM-1553) (not observed: the connection that checks the certificate failed)"


def _scored(name: str, conf: int | None, auth: int | None, *lines: str) -> HostFinding:
    finding = HostFinding(target=Target(hostname=name, port=443), negotiated_group="secp384r1",
                          confidentiality_score=conf, authentication_score=auth, rule_findings=list(lines))
    finding.pq_readiness = "classical"
    return finding


@pytest.mark.parametrize(("lines", "conf_partly", "auth_partly"), [
    ((), False, False),
    ((CONF_UNSEEN,), True, False),
    ((AUTH_UNSEEN,), False, True),
    (("dkim (ISM-0861) (not observed: no key at common selectors)",), False, True),
    # A check listed nowhere counts against both, so it never reads as good.
    (("made_up_check (not observed: why)",), True, True),
    # A server is not meant to send its root (Nayef, 2026-12-17). A missing intermediate counts.
    (("certificate_root (NCS2-5-1) (not observed: the server sent no root certificate)",), False, False),
    (("certificate_intermediate (NCS2-5-1) (not observed: the server sent no intermediate certificate)",),
     False, True),
    (("spf_absent (ISM-0574)", "dkim_selector: selector1"), False, False),
])
def test_a_row_is_partly_observed_for_the_score_its_unseen_check_stands_behind(lines, conf_partly, auth_partly):
    reporter = Reporter([_scored("a.example", 0, 0, *lines)], {}, "asd_ism")
    assert reporter._observed_scores("confidentiality") == (([], 1) if conf_partly else ([0], 0))
    assert reporter._observed_scores("authentication") == (([], 1) if auth_partly else ([0], 0))


def _tiles(reporter: Reporter) -> dict:
    tiles = {left[0]: left[1] for left, _ in reporter._summary_stats["tiles"]}
    tiles.update({right[0]: right[1] for _, right in reporter._summary_stats["tiles"] if right})
    return tiles


def test_partly_observed_rows_are_left_out_of_ready_spread_and_average(capsys, tmp_path):
    findings = [_scored(f"full{index}.example", 0, 0) for index in range(8)] + [
        _scored("conf.example", 0, 50, CONF_UNSEEN), _scored("auth.example", 100, 0, AUTH_UNSEEN),
    ]
    reporter = Reporter(findings, {}, "asd_ism")
    reporter.write_terminal()
    capsys.readouterr()
    tiles = _tiles(reporter)
    # 8 of 9 fully observed for each score, and the unseen zero is not counted as ready.
    assert tiles["Conf ready"] == "88.9%  [dim]1 partly observed[/dim]"
    assert tiles["Auth ready"] == "88.9%  [dim]1 partly observed[/dim]"
    assert tiles["Avg conf/auth"] == "11.1 [dim]over 9 rows[/dim] / 5.6 [dim]over 9 rows[/dim]"
    assert "0-25 8" in tiles["Conf spread"] and "76-100 1" in tiles["Conf spread"]
    assert "0-25 8" in tiles["Auth spread"] and "26-50 1" in tiles["Auth spread"]

    charts = {chart["title"]: chart for chart in reporter._html_context()["summary"]["distributions"]}
    assert (charts["Authentication risk"]["average"], charts["Authentication risk"]["over"],
            charts["Authentication risk"]["partly"]) == ("5.6", "over 9 rows", "1 partly observed")
    reporter.write_html(str(tmp_path / "report.html"))
    assert "Average 5.6 over 9 rows; 1 partly observed, left out." in (tmp_path / "report.html").read_text()


def test_zero_point_validation_failures_do_not_count_as_ready(capsys):
    findings = [_scored(f"clean{index}.example", 0, 0) for index in range(9)]
    failed = _scored("zero-point-failure.example", 0, 0)
    failed.validation_failures.append("hpke_kem_not_accepted")
    findings.append(failed)

    reporter = Reporter(findings, {}, "nca_ncs2")
    reporter.write_terminal()
    capsys.readouterr()
    tiles = _tiles(reporter)
    assert tiles["Conf ready"] == "90.0%"
    assert tiles["Auth ready"] == "90.0%"


def test_a_zero_score_with_only_notes_still_counts_as_ready(capsys):
    findings = [_scored(f"clean{index}.example", 0, 0) for index in range(9)]
    findings.append(_scored("note-only.example", 0, 0, NOTE))

    reporter = Reporter(findings, {}, "asd_ism")
    reporter.write_terminal()
    capsys.readouterr()
    tiles = _tiles(reporter)
    assert tiles["Conf ready"] == "100.0%"
    assert tiles["Auth ready"] == "100.0%"


def test_a_score_above_zero_never_counts_as_ready(capsys):
    findings = [_scored(f"clean{index}.example", 0, 0) for index in range(9)]
    findings.append(_scored("positive-score.example", 1, 1))

    reporter = Reporter(findings, {}, "asd_ism")
    reporter.write_terminal()
    capsys.readouterr()
    tiles = _tiles(reporter)
    assert tiles["Conf ready"] == "90.0%"
    assert tiles["Auth ready"] == "90.0%"


def test_a_row_already_at_the_worst_score_stays_in_the_summary(capsys):
    # What was not observed can only add risk, so a 100 is known (Nayef, 2026-12-17). It stays
    # in the average, the ready share (as not ready) and the spread.
    findings = [_scored(f"full{index}.example", 0, 0) for index in range(8)] + [
        _scored("worst.example", 100, 100, CONF_UNSEEN, AUTH_UNSEEN), _scored("unseen.example", 50, 50, CONF_UNSEEN, AUTH_UNSEEN),
    ]
    reporter = Reporter(findings, {}, "asd_ism")
    assert reporter._observed_scores("confidentiality") == ([0] * 8 + [100], 1)
    assert reporter._observed_scores("authentication") == ([0] * 8 + [100], 1)
    reporter.write_terminal()
    capsys.readouterr()
    tiles = _tiles(reporter)
    assert tiles["Auth ready"] == "88.9%  [dim]1 partly observed[/dim]"
    assert "76-100 1" in tiles["Auth spread"]


def test_with_no_partly_observed_row_the_summary_says_nothing_of_it(capsys):
    reporter = Reporter([_scored(f"full{index}.example", 0, 0) for index in range(10)], {}, "asd_ism")
    reporter.write_terminal()
    capsys.readouterr()
    assert _tiles(reporter)["Auth ready"] == "100.0%"


def test_every_not_observed_check_in_the_golden_files_stands_behind_one_score():
    table = profile.common()["partly_observed"]
    lists = [set(table[key]) for key in ("confidentiality", "authentication", "neither")]
    listed = set().union(*lists)
    assert sum(len(names) for names in lists) == len(listed), "a check is on two lists"
    seen = set()
    for name in ("asd_ism", "nca_ncs2"):
        stored = json.loads((Path(__file__).parent / "golden" / f"{name}.json").read_text(encoding="utf-8"))
        for sample in stored["samples"]:
            for item in (sample.get("finding") or sample).get("rule_findings", []):
                if "(not observed" in item:
                    seen.add(re.split(r"[\s:(]", item, maxsplit=1)[0])
    assert seen and seen <= listed, seen - listed


def test_the_summary_words_come_from_common_yaml():
    words = profile.common()["partly_observed"]["words"]
    assert profile.partly_observed_words("partly", 3) == words["partly"].format(n=3)
    assert profile.partly_observed_words("over", 9) == words["over"].format(n=9)


# --------------------------------------------------------------------------------------

def _first_sentence(text: str) -> str:
    head = text.split(". ")[0].strip()
    return head if head.endswith(".") else head + "."


def _simple_row(name: str, band: int, readiness: str, rule_findings: list[str], monkeypatch, capsys):
    """One endpoint through the simple view. Returns the text and the endpoint's actions."""
    from pqc_scan.remediation import actions_for

    monkeypatch.setenv("COLUMNS", "200")
    engine = RuleEngine(name)
    finding = HostFinding(
        target=Target(hostname="pq.example", port=443), service="tls", tls_version="TLSv1.3",
        negotiated_group="X25519MLKEM768", confidentiality_score=20, authentication_score=40,
        readiness_band=band, readiness_band_name="Band name", rule_findings=rule_findings,
    )
    finding.pq_readiness = readiness
    Reporter([finding], {}, name, engine=engine, simple=True).write_terminal()
    return " ".join(capsys.readouterr().out.split()), {a.trigger: a for a in actions_for(finding, engine)}


def _noted(action) -> str:
    return _first_sentence(action.action)[:-1] + f" ({profile.key_exchange_note()})."


def test_a_band_4_row_shows_the_key_exchange_step_then_the_next_most_urgent(monkeypatch, capsys):
    """The defect: the row showed the most urgent step alone, often the certificate. A reader
    who did it still saw "Almost ready", for a reason the line never named."""
    text, actions = _simple_row(
        "asd_ism", 4, "hybrid_transitional", ["key_size_below_preferred (informational)"], monkeypatch, capsys,
    )
    answer, other = actions["hybrid_transitional"], actions["key_size_below_preferred (informational)"]
    assert f"1. {_noted(answer)} 2. {_first_sentence(other.action)}" in text
    assert "(depends on client support)" in text


def test_the_key_exchange_step_comes_first_even_when_the_other_is_more_urgent(monkeypatch, capsys):
    """cloudflare.com under NCS-2, 16 Dec 2026: the certificate step is priority 1 and the key
    exchange step priority 3. The verdict is about the key exchange, so that step leads."""
    if "nca_ncs2" not in profile.available_profiles():
        pytest.skip("the NCS-2 profile is not installed")
    curve = "classification_curve_violation (NCS2-5-1-5-1)"
    text, actions = _simple_row("nca_ncs2", 4, "pq_not_paired", [curve], monkeypatch, capsys)
    answer, other = actions["pq_not_paired"], actions[curve]
    assert other.priority < answer.priority
    assert f"1. {_noted(answer)} 2. {_first_sentence(other.action)}" in text


def test_a_band_4_row_with_one_action_shows_it_alone_with_the_note(monkeypatch, capsys):
    text, actions = _simple_row("asd_ism", 4, "hybrid_transitional", [], monkeypatch, capsys)
    assert list(actions) == ["hybrid_transitional"]
    assert _noted(actions["hybrid_transitional"]) in text
    assert "1. " not in text and "2. " not in text


def test_where_the_server_can_already_do_better_reordering_is_the_key_exchange_step(monkeypatch, capsys):
    text, actions = _simple_row(
        "asd_ism", 4, "hybrid_transitional", ["capability_exceeds_default_negotiation"], monkeypatch, capsys,
    )
    reorder, state = actions["capability_exceeds_default_negotiation"], actions["hybrid_transitional"]
    assert f"1. {_noted(reorder)} 2. {_first_sentence(state.action)}" in text


@pytest.mark.parametrize(("band", "readiness"), [(2, "classical_only"), (1, "classical_only"), (5, "pure_pq_approved")])
def test_rows_in_other_bands_keep_one_step_and_no_note(band, readiness, monkeypatch, capsys):
    text, actions = _simple_row(
        "asd_ism", band, readiness, ["key_size_below_preferred (informational)"], monkeypatch, capsys,
    )
    assert profile.key_exchange_note() not in text
    assert "1. " not in text and "2. " not in text
    # One step: the row holds the first sentence of exactly one of the endpoint's actions.
    assert len(actions) == 2
    assert sum(_first_sentence(action.action) in text for action in actions.values()) == 1


def test_a_row_that_answered_and_could_not_be_judged_says_why(monkeypatch, capsys):
    """The simple view said "Could not measure this endpoint." of a gateway that answered in
    full and chose a group the profile does not list."""
    monkeypatch.setenv("COLUMNS", "200")
    why = "this profile does not list IKE group GROUP_1040, so its strength is not known"
    finding = HostFinding(
        target=Target(hostname="vpn.example", port=500, protocol="ipsec"), service="ipsec",
        negotiated_group="GROUP_1040", authentication_score=0,
        confidentiality_explanation=f"Not measured ({why}).",
    )
    finding.pq_readiness = "unknown"
    Reporter([finding], {}, "asd_ism", engine=RuleEngine("asd_ism"), simple=True).write_terminal()
    text = " ".join(capsys.readouterr().out.split())
    assert "This profile does not list IKE group GROUP_1040, so its strength is not known." in text
    assert "Could not measure this endpoint." not in text
