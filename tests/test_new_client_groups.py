"""A server that puts a hybrid first that today's browsers do not offer (tls.new_client_groups).

An ordinary handshake gives such a server's classical group, the same as from a server that
prefers the classical one. The scan asks once more, with the hybrid offered last.
"""
import html
import io
import logging
import ssl

import pytest
from local_tls import against, make_identity
from rich.console import Console
from test_key_share import NGINX, P384, X25519, Server, _openssl, _read

from pqc_scan import collectors, profile, tls_probe
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.remediation import actions_for
from pqc_scan.reporters import Reporter
from pqc_scan.scoring import Scorer

BEST = "SecP384r1MLKEM1024"
CODE = 0x11ED
WAITS = "key_exchange_waits_for_clients"
CAN = "capability_exceeds_default_negotiation"


@pytest.fixture(autouse=True)
def _quiet():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


def _scan(tmp_path, monkeypatch, order, name="nca_ncs2", level=None, second=None) -> tuple[HostFinding, RuleEngine, list[bytes]]:
    """The row of a TLS 1.3 server that picks groups in `order`. The certificate comes from a real
    server, and the choice of a group from one that reads each hello (Python's ssl cannot set a list
    of groups before 3.15). `second`, when given, answers instead of it when the hybrid is offered."""
    codes = {code: group for group, code in tls_probe.tls_groups().items()}
    choose = _openssl(*order)
    real = tls_probe.probe_negotiated

    def answer(hello: bytes):
        return second(hello) if second and CODE in _read(hello)[0] else choose(hello)

    server = Server(answer)

    async def negotiated(host, port, *args, **kwargs):
        return await real(host, server.port, *args, **kwargs)

    async def enumerate_groups(host, port, timeout, *args, groups=None, **kwargs):
        accepted = {codes[code] for code in order}
        return [tls_probe.ProbeResult(group, "supported" if group in accepted else "not_supported", "") for group in groups or []]

    monkeypatch.setattr(collectors, "probe_negotiated", negotiated)
    monkeypatch.setattr(collectors, "enumerate_groups", enumerate_groups)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(*make_identity(tmp_path))
    engine = RuleEngine(name)

    async def scan(port: int) -> HostFinding:
        probe = ProbeContext(engine=engine, timeout=3.0)
        finding = await run_probe(Target(hostname="127.0.0.1", port=port, classification=level), probe)
        scorer = Scorer(engine)
        scorer.calculate_scores(finding, probe.certificates, engine)
        scorer.assign_readiness_band(finding)
        return finding

    try:
        return against(context, scan), engine, server.hellos
    finally:
        server.listener.close()


def _lines(finding: HostFinding, key: str) -> list[str]:
    return [item for item in finding.rule_findings if item.startswith(key)]


def _advice(finding: HostFinding, engine: RuleEngine) -> str:
    return "\n".join(action.action for action in actions_for(finding, engine))


@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_a_server_that_follows_the_advice_is_not_told_to_do_it_again(tmp_path, monkeypatch, level):
    finding, engine, _ = _scan(tmp_path, monkeypatch, [CODE, P384], level=level)
    assert (finding.readiness_band, finding.pq_readiness) == (5, "hybrid_accepted")
    advice = _advice(finding, engine)
    assert "offer SecP384r1MLKEM1024 first" not in advice and "Put that group first" not in advice
    assert "Change nothing in the TLS group list" in advice
    assert not finding.capability_exceeds_default and not _lines(finding, CAN)


@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_a_server_that_prefers_p384_is_still_a_quick_fix(tmp_path, monkeypatch, level):
    finding, engine, _ = _scan(tmp_path, monkeypatch, [P384, CODE], level=level)
    assert (finding.readiness_band, finding.pq_readiness) == (3, "classical_only")
    assert "offer SecP384r1MLKEM1024 first" in _advice(finding, engine)
    assert _lines(finding, CAN) and not _lines(finding, WAITS)


def test_the_row_stays_honest_about_todays_clients(tmp_path, monkeypatch):
    follows, engine, _ = _scan(tmp_path, monkeypatch, [CODE, P384])
    prefers, _, _ = _scan(tmp_path, monkeypatch, [P384, CODE])
    # The group and the score are those of today's clients, whichever the server prefers.
    assert follows.negotiated_group == prefers.negotiated_group == "secp384r1"
    assert follows.confidentiality_score == prefers.confidentiality_score
    [line] = _lines(follows, WAITS)
    assert "today's browsers do not offer it and get secp384r1" in line
    assert Scorer(engine).finding_kind(line) == "note"


@pytest.mark.parametrize(("order", "said"), [([CODE, P384], True), ([P384, CODE], False)])
def test_the_summaries_say_what_browsers_get(tmp_path, monkeypatch, order, said):
    finding, engine, _ = _scan(tmp_path, monkeypatch, order)
    reporter = Reporter([finding], {}, "nca_ncs2", metadata={}, engine=engine, simple=True)
    console = Console(file=io.StringIO(), width=200)
    reporter._write_simple(console)
    assert ("today's browsers do not offer, so browsers still get a classical" in console.file.getvalue()) == said
    reporter.write_html(str(tmp_path / "report.html"))
    page = html.unescape((tmp_path / "report.html").read_text())
    assert ("1 only with clients that offer it, which today's browsers do not" in page) == said


def test_the_hybrid_is_offered_last_with_no_share_and_only_in_the_second_question(tmp_path, monkeypatch):
    _, _, hellos = _scan(tmp_path, monkeypatch, [CODE, P384])
    offers = [_read(hello) for hello in hellos]
    assert [CODE in groups for groups, _ in offers] == [False, True]
    assert offers[1][0][-1] == CODE and CODE not in offers[1][1]


def test_a_server_that_gives_todays_clients_a_rejected_group_keeps_its_band(tmp_path, monkeypatch):
    """Picks the hybrid, then X25519: a change is left to make for the clients of today."""
    finding, _, _ = _scan(tmp_path, monkeypatch, [CODE, X25519],
                          second=lambda hello: _openssl(CODE)(hello))
    assert finding.observations["new_client_group"] == BEST
    assert finding.readiness_band == 1 and not _lines(finding, WAITS)


def test_no_answer_to_the_second_question_is_said_and_changes_nothing(tmp_path, monkeypatch):
    finding, _, _ = _scan(tmp_path, monkeypatch, [CODE, P384], second=lambda hello: "reset")
    assert finding.readiness_band == 3 and finding.not_testable_reason is None
    [line] = _lines(finding, WAITS)
    assert "(not observed" in line


@pytest.mark.parametrize("order", [NGINX, [P384]])
def test_a_server_without_the_hybrid_is_asked_nothing_more(tmp_path, monkeypatch, order):
    finding, _, hellos = _scan(tmp_path, monkeypatch, order)
    assert not any(CODE in _read(hello)[0] for hello in hellos)
    assert "new_client_group" not in finding.observations


def test_the_ism_asks_nothing_more_and_does_not_change(tmp_path, monkeypatch):
    finding, _, hellos = _scan(tmp_path, monkeypatch, [CODE, P384], name="asd_ism")
    assert not any(CODE in _read(hello)[0] for hello in hellos)
    assert (finding.readiness_band, finding.pq_readiness) == (3, "classical_only")


@pytest.mark.parametrize(("name", "says"), [
    ("secp384r1", "not a post-quantum group"), ("NoSuchGroup", "not a post-quantum group"),
    ("X25519MLKEM768", "is in default_client_groups"),
])
def test_a_wrong_name_in_the_profile_stops_the_load(name, says):
    rules = RuleEngine("nca_ncs2").rules | {"tls": RuleEngine("nca_ncs2").rules["tls"] | {"new_client_groups": [name]}}
    problems = profile._semantic_problems(rules, Scorer(RuleEngine("nca_ncs2")).weights)
    assert any("tls.new_client_groups" in item and says in item for item in problems), problems
