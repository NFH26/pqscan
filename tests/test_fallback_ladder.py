"""The TLS fallback ladder, step by step, against local servers that misbehave on cue.

A step that fails for a network reason has learned nothing, and a later step's answer must
not become the row's verdict. These are the five places where that went wrong (A to E, Nayef,
16 Dec), each against a real socket on 127.0.0.1. Nothing leaves the machine.
"""
import asyncio
import contextlib
import logging
import ssl

import pytest
from local_tls import make_identity, scripted

from pqc_scan import collectors, probes, tls_probe
from pqc_scan import profile as rule_files
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.profile import is_post_quantum
from pqc_scan.scoring import Scorer
from pqc_scan.selftest import FAIL, PASS, UNREACHABLE, check


@pytest.fixture(autouse=True)
def _quiet():
    # The misbehaving servers make asyncio log on purpose. Quiet for these tests only: a
    # module-level logging.disable switched logging off for the whole test run.
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


@pytest.fixture(scope="module")
def identity(tmp_path_factory) -> tuple[str, str]:
    return make_identity(tmp_path_factory.mktemp("ladder"))


def _tls_server(identity, version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = version
    context.load_cert_chain(*identity)
    return context


def _scan(timeout: float = 1.0, deep: bool = False, classification: str | None = None):
    async def go(port: int):
        engine = RuleEngine("asd_ism")
        context = ProbeContext(engine=engine, timeout=timeout, enumerate_ciphers=deep)
        target = Target(hostname="127.0.0.1", port=port, protocol="tls", classification=classification)
        finding = await run_probe(target, context)
        scorer = Scorer(engine)
        scorer.calculate_scores(finding, context.certificates, engine)
        scorer.assign_readiness_band(finding)
        scorer.list_validation_failures(finding)
        return finding
    return go


def _case(**expect):
    return {"name": "a case", "host": "127.0.0.1", "port": 443, "expect": {"service": "tls", **expect}}


# The strict handshake answers with an alert and so does the raw TLS 1.2 hello: that is the
# path down the ladder to the permissive handshake (A) and the weak-suite probe (B).
REFUSED_TWICE = ["alert", "alert"]


# --------------------------------------------------------------------------------------
# A. The permissive handshake
# --------------------------------------------------------------------------------------

def test_a_reset_permissive_handshake_leaves_the_row_not_reached_and_asks_nothing_more():
    finding, seen = scripted([*REFUSED_TWICE, "reset", "suite:000a"], _scan())
    # The weak-suite probe is not asked: it used to be, and its answer became the verdict.
    assert seen == [*REFUSED_TWICE, "reset"]
    assert finding.not_testable_reason == "connection_reset"
    assert not finding.obsolete_tls_only and finding.readiness_band is None
    assert any("the permissive handshake got no answer" in error for error in finding.handshake_errors)


def test_a_permissive_handshake_closed_right_after_the_hello_is_a_refusal_as_before():
    # Some servers refuse by closing. Then the weak-suite probe is asked, and its answer is
    # an answer: here it chooses 3DES, and the row is obsolete only.
    finding, seen = scripted([*REFUSED_TWICE, "close", "suite:000a"], _scan())
    assert seen[:4] == [*REFUSED_TWICE, "close", "suite:000a"]
    assert finding.obsolete_tls_only and finding.cipher_suite == "TLS_RSA_WITH_3DES_EDE_CBC_SHA"


# --------------------------------------------------------------------------------------
# B. The weak-suite probe
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("step", "reason", "words"), [
    ("silent", "timeout", "during the weak-suite probe"),
    ("reset", "connection_reset", "the weak-suite probe got no answer"),
])
def test_a_weak_suite_probe_with_no_answer_leaves_the_row_not_reached(step, reason, words):
    """It used to write the permissive handshake's error in its place, which no reason reads:
    the row was "not measured" with no reason, and the self-test counted it wrong."""
    finding, _ = scripted([*REFUSED_TWICE, "alert", step], _scan())
    assert finding.not_testable_reason == reason
    assert any(words in error for error in finding.handshake_errors)
    assert check(_case(measured=True), finding).status == UNREACHABLE


def test_a_weak_suite_probe_that_was_refused_is_a_server_that_refused_everything():
    finding, _ = scripted([*REFUSED_TWICE, "alert", "alert"], _scan())
    assert finding.not_testable_reason is None and finding.confidentiality_score is None
    assert any(error.startswith("Obsolete TLS probe failed") for error in finding.handshake_errors)


# --------------------------------------------------------------------------------------
# C. A post-quantum group probe with no answer
# --------------------------------------------------------------------------------------

def test_a_group_probe_that_got_no_answer_keeps_the_group_it_asked_about():
    async def ask(port):
        return await tls_probe.enumerate_groups("127.0.0.1", port, 1.0, groups=["x25519", "X25519MLKEM768"])

    results, _ = scripted(["silent"], ask)
    assert sorted((item.group, item.status, item.reason) for item in results) == [
        ("X25519MLKEM768", "not_testable", "timeout"), ("x25519", "not_testable", "timeout"),
    ]


def _classical_tls13(monkeypatch, pq_answer: tuple[str, str]):
    """A real TLS 1.3 server that negotiates x25519. The group probes are the canned part:
    the post-quantum one answers as given, the classical ones are supported."""
    async def enumerate_groups(host, port, timeout, *args, groups=None, **kwargs):
        return [
            tls_probe.ProbeResult(group, *pq_answer) if is_post_quantum(group)
            else tls_probe.ProbeResult(group, "supported", "server_hello")
            for group in groups or []
        ]

    async def negotiated(*args, **kwargs):
        return tls_probe.ProbeResult("x25519", "supported", "server_hello")

    monkeypatch.setattr(collectors, "enumerate_groups", enumerate_groups)
    monkeypatch.setattr(collectors, "probe_negotiated", negotiated)


@pytest.fixture
def pq_unheard(identity, monkeypatch):
    _classical_tls13(monkeypatch, ("not_testable", "timeout"))
    finding, _ = scripted(["tls"], _scan(), _tls_server(identity, ssl.TLSVersion.TLSv1_3))
    return finding


def test_the_row_names_the_post_quantum_probes_that_got_no_answer_and_keeps_band_2(pq_unheard):
    unheard = pq_unheard.observations["post_quantum_support_not_observed"]
    assert unheard and all(is_post_quantum(group) for group in unheard)
    assert pq_unheard.readiness_band == 2
    lines = [item for item in pq_unheard.rule_findings if item.startswith("post_quantum_support")]
    assert len(lines) == 1 and lines[0].endswith("got no answer)") and unheard[0] in lines[0]


def _simple_view(finding, capsys, monkeypatch) -> str:
    from pqc_scan.reporters import Reporter

    # Wide enough that no cell wraps, so a step reads as one string.
    monkeypatch.setenv("COLUMNS", "200")
    Reporter([finding], {}, "asd_ism", engine=RuleEngine("asd_ism"), simple=True).write_terminal()
    return " ".join(capsys.readouterr().out.split())


def test_the_simple_view_says_post_quantum_support_could_not_be_checked(pq_unheard, capsys, monkeypatch):
    out = _simple_view(pq_unheard, capsys, monkeypatch)
    assert "Post-quantum support could not be checked" in out and "Not ready" not in out
    step = rule_files.simple_view_text("post_quantum_support_not_observed_step")
    assert step == "Check whether the server supports a post-quantum key exchange; if it does not, enable one."
    assert step in out


def test_a_band_1_row_keeps_its_own_result_and_step(identity, monkeypatch, capsys):
    # A known problem is not hidden behind an unknown one. At SECRET, x25519 is not approved:
    # band 1. The unanswered post-quantum probe is still listed as not observed.
    _classical_tls13(monkeypatch, ("not_testable", "timeout"))
    finding, _ = scripted(["tls"], _scan(classification="S"), _tls_server(identity, ssl.TLSVersion.TLSv1_3))
    assert finding.readiness_band == 1
    assert finding.observations["post_quantum_support_not_observed"]
    assert any(item.startswith("post_quantum_support (not observed") for item in finding.rule_findings)
    out = _simple_view(finding, capsys, monkeypatch)
    assert "Not ready" in out and "Post-quantum support could not be checked" not in out
    assert rule_files.simple_view_text("post_quantum_support_not_observed_step") not in out


def test_self_test_cases_about_post_quantum_capability_are_not_reached_on_that_row(pq_unheard):
    # Band 3 is not ruled out, so neither is the capability finding.
    for expect in ({"min_band": 3}, {"max_band": 2}, {"findings": ["capability_exceeds_default_negotiation"]}):
        result = check(_case(**expect), pq_unheard)
        assert result.status == UNREACHABLE and result.detail == "not reachable from here (post-quantum support not observed)"
    # What the handshake read is judged: the state of the group in use, the score.
    assert check(_case(readiness="classical_only", measured=True), pq_unheard).status == PASS
    assert check(_case(readiness="hybrid_transitional"), pq_unheard).status == FAIL


@pytest.mark.parametrize("pq_answer", [("not_supported", "tls_alert"), ("not_supported", "selected_29")])
def test_a_post_quantum_probe_that_was_answered_leaves_no_line(identity, monkeypatch, pq_answer):
    _classical_tls13(monkeypatch, pq_answer)
    finding, _ = scripted(["tls"], _scan(), _tls_server(identity, ssl.TLSVersion.TLSv1_3))
    assert "post_quantum_support_not_observed" not in finding.observations
    assert finding.readiness_band == 2


# --------------------------------------------------------------------------------------
# D. --deep: one suite at a time
# --------------------------------------------------------------------------------------

SUITES = {0x000A: "DES-CBC3-SHA", 0x0005: "RC4-SHA"}


def _offer_each():
    async def go(port):
        return await tls_probe.enumerate_cipher_suites("127.0.0.1", port, timeout=0.5, suites=SUITES)
    return go


@pytest.mark.parametrize(("steps", "expected", "connections"), [
    # A timeout is no answer: unanswered, not refused, and not asked again.
    (["silent"], ([], [], ["DES-CBC3-SHA", "RC4-SHA"]), 2),
    # A reset or a close right after the hello is a refusal, after one more try.
    (["reset"], ([], ["DES-CBC3-SHA", "RC4-SHA"], []), 4),
    (["close"], ([], ["DES-CBC3-SHA", "RC4-SHA"], []), 4),
    # The second try is the answer.
    (["reset", "suite:000a", "alert"], (["DES-CBC3-SHA"], ["RC4-SHA"], []), 3),
    (["silent", "alert"], ([], ["RC4-SHA"], ["DES-CBC3-SHA"]), 2),
    (["suite:000a", "suite:0005"], (["DES-CBC3-SHA", "RC4-SHA"], [], []), 2),
])
def test_each_single_suite_offer(steps, expected, connections):
    result, seen = scripted(steps, _offer_each())
    assert result == expected and len(seen) == connections


def _deep_row(identity, monkeypatch, answer: tuple[list[str], list[str], list[str]]):
    async def canned(*args, **kwargs):
        return answer

    monkeypatch.setattr(probes, "enumerate_cipher_suites", canned)
    finding, _ = scripted(["tls"], _scan(deep=True), _tls_server(identity))
    return [item for item in finding.rule_findings if item.startswith("accepted_suites")], finding


def test_suites_with_no_answer_are_named_on_the_row(identity, monkeypatch):
    lines, finding = _deep_row(identity, monkeypatch, (["RC4-SHA"], [], ["DES-CBC3-SHA"]))
    assert lines == ["accepted_suites (not observed: the single-suite probe for DES-CBC3-SHA got no answer)"]
    assert finding.accepted_cipher_suites == ["RC4-SHA"]


def test_when_no_single_suite_probe_was_answered_the_whole_check_is_not_observed(identity, monkeypatch):
    lines, finding = _deep_row(identity, monkeypatch, ([], [], ["DES-CBC3-SHA", "RC4-SHA"]))
    assert lines == ["accepted_suites (not observed: no single-suite probe got an answer)"]
    assert not any(item.startswith("unapproved_cipher_accepted") for item in finding.rule_findings)


def test_a_deep_check_that_was_answered_says_nothing_of_the_kind(identity, monkeypatch):
    lines, finding = _deep_row(identity, monkeypatch, ([], ["DES-CBC3-SHA", "RC4-SHA"], []))
    assert lines == [] and "accepted_suites_not_observed" not in finding.observations


# --------------------------------------------------------------------------------------
# E. The server closes the connection during the strict handshake
# --------------------------------------------------------------------------------------

def test_a_close_is_asked_once_more_and_twice_is_the_written_reason():
    finding, seen = scripted(["close", "close", "tls"], _scan())
    assert seen == ["close", "close"]
    assert finding.not_testable_reason == "closed_during_handshake"
    assert finding.confidentiality_explanation == "Not measured (the server closed the connection during the handshake)."
    assert any(error.startswith("closed_during_handshake:") for error in finding.handshake_errors)
    # Before 0.7.2 a close was read as a reset, which the self-test counted as not reached. It still does.
    assert check(_case(measured=True), finding).status == UNREACHABLE


def test_a_close_followed_by_a_handshake_is_measured(identity):
    finding, seen = scripted(["close", "tls"], _scan(), _tls_server(identity))
    assert seen[:2] == ["close", "tls"]
    assert finding.tls_version == "TLSv1.2" and finding.not_testable_reason is None


def test_a_close_after_the_server_began_answering_is_a_close_too():
    finding, seen = scripted(["half", "half"], _scan())
    assert seen == ["half", "half"] and finding.not_testable_reason == "closed_during_handshake"


def test_a_reset_is_not_a_close_and_is_not_asked_again():
    finding, seen = scripted(["reset", "tls"], _scan())
    assert seen == ["reset"] and finding.not_testable_reason == "connection_reset"


async def _smtp(reader, writer):
    """Accepts STARTTLS. What follows it is up to the test."""
    with contextlib.suppress(OSError, asyncio.IncompleteReadError):
        for reply in (b"220 mail.example ESMTP\r\n", b"250 STARTTLS\r\n", b"220 go ahead\r\n"):
            writer.write(reply)
            await writer.drain()
            if not reply.startswith(b"220 go"):
                await reader.readuntil(b"\r\n")
        await reader.read(1)


@pytest.mark.parametrize("protocol, during", [
    ("tls", "handshake"), ("starttls:smtp", "handshake"), ("starttls:smtp", "negotiation"),
])
def test_an_aborted_connection_is_a_reset_one(monkeypatch, protocol, during):
    """Windows can report the cut that is a reset elsewhere as WSAECONNABORTED. Such a row had no
    reason, and the self-test called the endpoint wrong. Raised here, so that every system sees it."""
    raised: list[OSError] = []

    async def scan(error: OSError):
        async def cut(*args, **kwargs):
            raised.append(error)
            raise error

        with monkeypatch.context() as patch:
            if during == "handshake":
                patch.setattr(asyncio.StreamWriter, "start_tls", cut)
            else:
                patch.setattr(collectors.NativeTLSCollector, "_perform_starttls", cut)
            server = await asyncio.start_server(_smtp, "127.0.0.1", 0)
            try:
                return await run_probe(
                    Target(hostname="127.0.0.1", port=server.sockets[0].getsockname()[1], protocol=protocol),
                    ProbeContext(engine=RuleEngine("asd_ism"), timeout=2))
            finally:
                server.close()

    aborted, reset = (asyncio.run(scan(error)) for error in (
        ConnectionAbortedError(10053, "An established connection was aborted by the software in your host machine"),
        ConnectionResetError(10054, "An existing connection was forcibly closed by the remote host")))
    assert [type(error) for error in raised] == [ConnectionAbortedError, ConnectionResetError]
    assert aborted.handshake_errors[0].startswith("ConnectionAbortedError: [Errno 10053]")
    assert aborted.not_testable_reason == reset.not_testable_reason == "connection_reset"
    assert (aborted.readiness_band, aborted.confidentiality_score) == (None, None)
    assert check(_case(measured=True), aborted).status == UNREACHABLE


def test_the_simple_view_gives_the_reason(capsys):
    from pqc_scan.reporters import Reporter

    finding, _ = scripted(["close", "close"], _scan())
    Reporter([finding], {}, "asd_ism", engine=RuleEngine("asd_ism"), simple=True).write_terminal()
    out = " ".join(capsys.readouterr().out.split())
    assert "The server closed the connection during the handshake." in out


def test_asyncio_reports_a_close_and_a_reset_apart_on_this_python():
    """What the collector relies on: a close during the TLS handshake comes back as a
    ConnectionResetError with no errno, a reset with ECONNRESET."""
    async def handshake(port):
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        _, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await asyncio.wait_for(writer.start_tls(context, server_hostname="127.0.0.1"), 3)
        except Exception as error:
            return error
        return None

    closed, _ = scripted(["close"], handshake)
    reset, _ = scripted(["reset"], handshake)
    assert collectors._closed_by_server(closed) and not collectors._closed_by_server(reset)
