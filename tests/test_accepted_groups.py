"""R17: the TLS groups a server accepts beside the one it picks.

The group probes were there before. What is new is that their answers are judged, so most of
this is about what counts as an answer. Nothing leaves the machine.
"""
import asyncio
import hashlib
import logging
import random
import socket
import threading
import time

import pytest
from local_tls import scripted

from pqc_scan import collectors, profile, tls_probe
from pqc_scan.collectors import HostObservation, NativeTLSCollector
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.remediation import actions_for
from pqc_scan.scoring import Scorer

BARRED = "unapproved_group_accepted"
SHORT = "nonconforming_post_quantum_group_accepted"
BEST = "SecP384r1MLKEM1024"
HYBRID = "X25519MLKEM768"


@pytest.fixture(autouse=True)
def _quiet():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


def _judge(finding: HostFinding, engine: RuleEngine) -> HostFinding:
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    scorer.list_validation_failures(finding)
    return finding


def _row(name: str, picks: str, accepts: list[str], level: str | None = None, version: str = "TLSv1.3",
         **observations) -> HostFinding:
    return _judge(HostFinding(
        target=Target(hostname="x.example", classification=level), tls_version=version,
        cipher_suite="TLS_AES_256_GCM_SHA384" if version == "TLSv1.3" else "ECDHE-RSA-AES256-GCM-SHA384",
        negotiated_group=picks, pq_status="supported", groups_supported=accepts, observations=observations,
    ), RuleEngine(name))


def _lines(finding: HostFinding, key: str) -> list[str]:
    return [item for item in finding.rule_findings if item.startswith(key)]


# --------------------------------------------------------------------------------------
# The findings
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("name", "level", "accepts", "named"), [
    ("nca_ncs2", None, ["x25519", "secp256r1", "secp384r1"], "(NCS2-4-3-2-2): x25519 (NCS2-2-4-3), secp256r1 (NCS2-2-4-3)"),
    ("nca_ncs2", None, ["ffdhe2048", "MLKEM512"], "(NCS2-4-3-2-2): ffdhe2048 (NCS2-2-4-2-3), MLKEM512 (NCS2-2-5-4)"),
    ("nca_ncs2", "advanced", ["ffdhe2048", "MLKEM512"],
     "(NCS2-4-3-2-2): ffdhe2048 (NCS2-2-4-2-2), MLKEM512 (NCS2-2-5-4)"),
    ("nca_ncs2", None, ["ffdhe3072", "brainpoolP384r1tls13"], None),
    ("nca_ncs2", "advanced", ["ffdhe3072", "brainpoolP384r1tls13"],
     "(NCS2-4-3-2-2): ffdhe3072 (NCS2-2-4-2-2), brainpoolP384r1tls13 (NCS2-2-4-3-1)"),
    ("asd_ism", None, ["x25519", "secp256r1", "ffdhe2048"], None),
    ("asd_ism", None, ["MLKEM512"], "(ISM-0471): MLKEM512"),
    ("asd_ism", "S", ["x25519", "secp256r1"], "(ISM-0471, ISM-1759, ISM-1761): x25519"),
    ("asd_ism", "TS", ["x25519", "secp256r1"], "(ISM-0471, ISM-1759, ISM-1762): x25519, secp256r1"),
])
def test_a_group_not_accepted_at_the_level_is_named(name, level, accepts, named):
    finding = _row(name, BEST, [BEST, *accepts], level)
    assert _lines(finding, BARRED) == ([f"{BARRED} {named}"] if named else [])


@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_every_group_ncs2_does_not_accept_has_its_own_section(level):
    engine = RuleEngine("nca_ncs2").at(level)
    asked = profile.tls_group_names_for_version(engine.probe_groups(), "TLSv1.3")
    barred = {name for name in asked if engine.is_not_accepted(engine.classify_key_exchange(name))}
    cited = {key.split(".", 1)[1] for key in engine.rules["controls"] if key.startswith(f"{BARRED}.")}
    assert barred and cited == barred


@pytest.mark.parametrize(("level", "picks", "accepted", "raised"), [
    (None, BEST, HYBRID, True),
    (None, BEST, "MLKEM1024", True),
    ("advanced", BEST, HYBRID, True),
    ("advanced", "MLKEM1024", HYBRID, True),
    ("advanced", HYBRID, "MLKEM1024", True),
    (None, "MLKEM1024", HYBRID, True),           # the same class as the pick
    (None, "secp384r1", HYBRID, True),           # a better class than the pick
    ("advanced", "secp384r1", HYBRID, True),
    (None, "x25519", HYBRID, True),
    (None, HYBRID, HYBRID, False),               # the pick itself
    (None, HYBRID, BEST, False),                 # an accepted hybrid
    (None, "secp384r1", BEST, False),
    (None, BEST, "secp384r1", False),            # an accepted classical group
    (None, "unknown", HYBRID, False),
])
def test_an_accepted_post_quantum_group_that_falls_short_is_a_finding_whatever_the_pick(level, picks, accepted, raised):
    finding = _row("nca_ncs2", picks, [picks, accepted], level)
    sections = "NCS2-4-3-2-2, NCS2-2-5-2" + (", NCS2-2-5-4-2" if level == "advanced" else "")
    expected = f"{SHORT} ({sections}): {accepted}"
    assert _lines(finding, SHORT) == ([expected] if raised else [])


@pytest.mark.parametrize("level", [None, "advanced"])
@pytest.mark.parametrize("picks", [BEST, HYBRID, "secp384r1"])
def test_only_a_server_that_does_not_pick_the_best_hybrid_is_told_to_put_it_first(picks, level):
    finding = _row("nca_ncs2", picks, [BEST, HYBRID, "MLKEM1024", "secp384r1"], level)
    actions = actions_for(finding, RuleEngine("nca_ncs2"))
    # The finding's advice is only about the groups it lists. Where the server picks a lesser
    # group, the advice for its readiness state is what names the hybrid to move to.
    advice = next(item.action for item in actions if item.trigger.startswith(SHORT))
    assert advice.startswith("Take the listed post-quantum groups out")
    asks = [item.action for item in actions
            if BEST in item.action and item.action.startswith(("Enable", "Add", "Move to", "Turn on", "Put", "Make sure"))]
    assert bool(asks) == (picks != BEST)


def test_the_ism_has_no_finding_for_a_post_quantum_group_that_falls_short():
    for picks in ("MLKEM1024", "secp384r1"):
        assert not _lines(_row("asd_ism", picks, [picks, HYBRID]), SHORT)


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
def test_the_group_the_server_picks_is_not_also_named_as_accepted(name):
    finding = _row(name, "MLKEM512", ["MLKEM512", "secp384r1"])
    assert _lines(finding, "key_exchange_not_approved") and not _lines(finding, BARRED)


def test_the_points_are_charged_once_and_no_band_moves():
    clean = _row("nca_ncs2", BEST, [BEST, "secp384r1"])
    barred = _row("nca_ncs2", BEST, [BEST, "x25519", "secp256r1", "MLKEM512"])
    below = _row("nca_ncs2", BEST, [BEST, HYBRID, "SecP256r1MLKEM768", "MLKEM768"])
    both = _row("nca_ncs2", BEST, [BEST, HYBRID, "x25519"])
    extra = [row.confidentiality_score - clean.confidentiality_score for row in (barred, below, both)]
    assert extra == [35, 5, 40]
    assert {row.readiness_band for row in (clean, barred, below, both)} == {5}
    scorer = Scorer(RuleEngine("nca_ncs2"))
    assert {scorer.finding_kind(line) for line in (*_lines(both, BARRED), *_lines(both, SHORT))} == {"finding"}


def test_beside_a_classical_pick_the_points_are_charged_once_and_no_band_moves():
    # SecP384r1MLKEM1024 is accepted in both, so both can already do post-quantum.
    clean = _row("nca_ncs2", "secp384r1", ["secp384r1", BEST])
    short = _row("nca_ncs2", "secp384r1", ["secp384r1", BEST, HYBRID, "SecP256r1MLKEM768", "MLKEM768"])
    assert short.confidentiality_score - clean.confidentiality_score == 5
    assert short.readiness_band == clean.readiness_band
    assert len(_lines(short, SHORT)) == 1


def test_under_the_ism_it_has_the_points_of_an_unapproved_suite_and_no_band_change():
    clean, barred = _row("asd_ism", BEST, [BEST]), _row("asd_ism", BEST, [BEST, "MLKEM512", "x25519"])
    assert Scorer(RuleEngine("asd_ism")).finding_kind(_lines(barred, BARRED)[0]) == "finding"
    assert barred.confidentiality_score - clean.confidentiality_score == 35
    assert clean.readiness_band == barred.readiness_band


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
def test_an_accepted_group_costs_what_an_accepted_suite_costs(name):
    points = RuleEngine(name).scoring["confidentiality"]["protocol"]
    assert points[BARRED] == points["unapproved_cipher_accepted"] == 35


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
@pytest.mark.parametrize("accepts", [[BEST], [BEST, "x25519"], [BEST, HYBRID], [BEST, HYBRID, "x25519", "MLKEM512"]])
def test_verify_charges_the_same_for_the_groups_openssl_was_given(name, accepts):
    from pqc_scan.verify import _groups_to_ask, independent_scores

    row = _row(name, BEST, accepts)
    asked = _groups_to_ask(name, None)
    facts = {"group": BEST, "pq_groups": [BEST], "tls_version": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384",
             "accepted_groups": [group for group in accepts if group in asked]}
    assert independent_scores(facts, {}, name)[0] == row.confidentiality_score


def test_a_profile_without_the_check_says_nothing(monkeypatch):
    on = RuleEngine.check_on
    monkeypatch.setattr(RuleEngine, "check_on", lambda self, check: check != "tls.accepted_groups" and on(self, check))
    for version in ("TLSv1.3", "TLSv1.2"):
        finding = _row("nca_ncs2", BEST, [BEST, HYBRID, "x25519"], version=version, accepted_groups_unanswered=["MLKEM512"])
        assert not any(_lines(finding, key) for key in (BARRED, SHORT, "accepted_groups"))


# --------------------------------------------------------------------------------------
# Not observed
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("name", "reference"), [("asd_ism", "ISM-0471"), ("nca_ncs2", "NCS2-4-3-2-2")])
def test_below_tls13_the_accepted_groups_are_not_observed(name, reference):
    for version in ("TLSv1.2", "TLSv1"):
        assert _lines(_row(name, "secp384r1", [], version=version), "accepted_groups") == [
            f"accepted_groups ({reference}) (not observed: below TLS 1.3, groups are asked for one by one with --deep only)"]
    assert not _lines(_row(name, "secp384r1", ["secp384r1"]), "accepted_groups")


def test_only_an_unheard_group_that_would_be_a_finding_is_named():
    unheard = ["secp384r1", "x25519", HYBRID, "MLKEM512"]
    names = {
        ("nca_ncs2", BEST): "the probes for x25519, X25519MLKEM768, MLKEM512",
        ("nca_ncs2", "secp384r1"): "the probes for x25519, X25519MLKEM768, MLKEM512",
        ("nca_ncs2", "unknown"): "the probes for x25519, MLKEM512",     # no finding by class without a pick
        ("asd_ism", BEST): "the probe for MLKEM512",
    }
    for (name, picks), probes in names.items():
        finding = _row(name, picks, [picks], accepted_groups_unanswered=unheard)
        assert [line.split("observed: ")[1] for line in _lines(finding, "accepted_groups")] == [f"{probes} got no answer)"]
        assert not _lines(finding, BARRED) and not _lines(finding, SHORT)
    assert not _lines(_row("nca_ncs2", BEST, [BEST], accepted_groups_unanswered=["secp384r1"]), "accepted_groups")


def test_a_weight_for_the_group_that_falls_short_needs_the_class_finding():
    rules, scoring = RuleEngine("nca_ncs2").rules, RuleEngine("nca_ncs2").scoring
    assert profile._class_finding_problems(rules, scoring) == []
    without = {table: value for table, value in rules["class_findings"].items() if table != "tls.accepted_groups"}
    assert any(SHORT in problem for problem in profile._class_finding_problems({**rules, "class_findings": without}, scoring))
    unused = {**rules["class_findings"], "tls.accepted_groups": {"NOT_PSS": [SHORT]}}
    assert profile._class_finding_problems({**rules, "class_findings": unused}, scoring)


# --------------------------------------------------------------------------------------
# The wire: the same hellos, the same number of them
# --------------------------------------------------------------------------------------

# SHA-256 over every group probe's hello in turn, as commit 611e676 built them, with the random
# bytes set to zero, and how many there are.
SENT_BEFORE = {
    "asd_ism": (17, "650e4b3b95204eac85d458c422121186b9b37cb75e63a6cfd4925e8ae18e7d04"),
    "nca_ncs2": (19, "8a0edff060a8a7005ade7d3ac5da259b50c8a37caf467d4922ea8d1f5e800663"),
}


class GroupServer:
    """Answers every connection with what `reply(hello)` returns, and keeps the hellos. None
    says nothing and leaves the connection open."""

    def __init__(self, reply) -> None:
        self.reply = reply
        self.hellos: list[bytes] = []
        self.listener = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection: socket.socket) -> None:
        connection.settimeout(20)
        try:
            with connection:
                hello = connection.recv(4096)
                self.hellos.append(hello)
                answer = self.reply(hello)
                if answer is None:
                    connection.recv(1)
                else:
                    connection.sendall(answer)
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *args) -> None:
        self.listener.close()


def _record(kind: int, payload: bytes) -> bytes:
    return bytes([kind, 3, 3]) + len(payload).to_bytes(2, "big") + payload


def _retry(group: int) -> bytes:
    """A HelloRetryRequest that names this group: how a server says it accepts it."""
    share = b"\x00\x33\x00\x02" + group.to_bytes(2, "big")
    extensions = b"\x00\x2b\x00\x02\x03\x04" + share
    body = (b"\x03\x03" + tls_probe.HRR_RANDOM + b"\x20" + bytes(32) + b"\x13\x02\x00"
            + len(extensions).to_bytes(2, "big") + extensions)
    return _record(0x16, b"\x02" + len(body).to_bytes(3, "big") + body)


ALERT = _record(0x15, b"\x02\x28")


def _asked(hello: bytes) -> int:
    """The one group a probe's hello offers."""
    at = hello.index(b"\x00\x0a\x00\x04\x00\x02")
    return int.from_bytes(hello[at + 6:at + 8], "big")


def _enumerate(port: int, name: str, timeout: float = 2.0):
    return asyncio.run(tls_probe.enumerate_groups(
        "127.0.0.1", port, timeout, groups=RuleEngine(name).probe_groups()))


@pytest.mark.parametrize("name", list(SENT_BEFORE))
def test_the_group_probes_send_what_they_sent_before(monkeypatch, name):
    monkeypatch.setattr(tls_probe.os, "urandom", lambda length: bytes(length))
    codes = tls_probe.tls_groups()
    groups = profile.tls_group_names_for_version(RuleEngine(name).probe_groups(), "TLSv1.3")
    # The hello now offers more signatures. With the three it offered, nothing else differs.
    built = b"".join(
        tls_probe._client_hello("example.test", [codes[group]], signature_schemes=[0x0403, 0x0804, 0x0401]) for group in groups
    )
    assert (len(groups), hashlib.sha256(built).hexdigest()) == SENT_BEFORE[name]
    expected = sorted(tls_probe._client_hello("127.0.0.1", [codes[group]]) for group in groups)
    with GroupServer(lambda hello: ALERT) as server:
        assert {result.status for result in _enumerate(server.port, name)} == {"not_supported"}
        assert sorted(server.hellos) == expected          # one connection for each group, no more


def test_a_group_the_server_names_is_accepted_and_an_alert_is_a_refusal():
    codes = tls_probe.tls_groups()
    takes = {codes["x25519"], codes[HYBRID]}
    with GroupServer(lambda hello: _retry(_asked(hello)) if _asked(hello) in takes else ALERT) as server:
        results = _enumerate(server.port, "nca_ncs2")
    assert {item.group for item in results if item.status == "supported"} == {"x25519", HYBRID}
    assert {item.status for item in results} == {"supported", "not_supported"}


# --------------------------------------------------------------------------------------
# Silent, cut off and malformed replies, and time
# --------------------------------------------------------------------------------------

X25519 = 0x001D


def _probe(reply, timeout: float = 1.0):
    with GroupServer(lambda hello: reply) as server:
        return asyncio.run(tls_probe.probe_group("127.0.0.1", server.port, "x25519", timeout))


def test_a_silent_or_reset_connection_is_no_answer():
    for step in ("silent", "reset", "close", "half"):
        result, _ = scripted([step], lambda port: tls_probe.probe_group("127.0.0.1", port, "x25519", 0.3))
        assert result.status == "not_testable", step


def test_a_reply_cut_short_is_never_accepted_and_never_refused():
    for whole in (_retry(X25519), ALERT):
        for length in range(len(whole)):
            assert _probe(whole[:length]).status == "not_testable", length


def test_a_hello_whose_record_ends_early_is_never_accepted():
    """The record is whole and the hello inside it is not, though the part names the group."""
    payload = _retry(X25519)[5:]
    longer = payload[:1] + (len(payload) + 40).to_bytes(3, "big") + payload[4:]
    assert _probe(_record(0x16, longer)).status == "not_testable"


@pytest.mark.parametrize("reply", [
    _record(0x15, b""), _record(0x15, b"\x02"), _record(0x15, b"\x4d\x28"), _record(0x15, b"\x02\x28\x00"),
    _record(0x17, b"\x00" * 40), b"HTTP/1.1 400 Bad Request\r\n\r\n", _record(0x16, b""),
    b"\x16\x03\x03\xff\xff" + bytes(65_535), random.Random(17).randbytes(300_000),
], ids=lambda reply: f"{reply[:4].hex()}-{len(reply)}-bytes")
def test_a_malformed_or_oversized_reply_is_no_answer(reply):
    assert _probe(reply).status == "not_testable"


def test_a_random_reply_never_breaks_the_probe_and_is_never_taken_for_the_group():
    """Through the socket. "supported" needs a whole hello that names the group asked about."""
    rng = random.Random(611)
    seeds = [_retry(X25519), _retry(0x0017), ALERT]
    named = X25519.to_bytes(2, "big")
    seen = set()
    current = [b""]
    started = time.monotonic()

    async def ask(port: int):
        return await tls_probe.probe_group("127.0.0.1", port, "x25519", 1.0)

    with GroupServer(lambda hello: current[0]) as server:
        for _ in range(600):
            data = bytearray(rng.choice(seeds))
            way = rng.randrange(4)
            if way == 0:
                data = bytearray(rng.randbytes(rng.randrange(1, 200)))
            elif way == 1:
                for _ in range(rng.randrange(1, 4)):
                    data[rng.randrange(len(data))] = rng.randrange(256)
            elif way == 2:
                data = data[:rng.randrange(1, len(data) + 1)] + rng.randbytes(rng.randrange(20))
            else:
                data = bytearray(_record(rng.choice([0x15, 0x16]), rng.randbytes(rng.randrange(4000))))
            current[0] = bytes(data)
            result = asyncio.run(ask(server.port))
            seen.add(result.status)
            if result.status == "supported":
                assert data[0] == 0x16 and data[5] == 2 and named in data
                assert len(data) >= 9 + int.from_bytes(data[6:9], "big")
            elif result.status == "not_supported":
                assert data[0] in (0x15, 0x16)
    assert seen == {"supported", "not_supported", "not_testable"}
    assert time.monotonic() - started < 60


def test_all_group_probes_together_stop_at_the_cap():
    """A server that answers the first groups and stalls on the rest: what it answered is kept,
    the rest is not answered, and the time is the cap and not a timeout for each round."""
    codes = tls_probe.tls_groups()
    answered = {codes["secp224r1"], codes["secp256r1"], codes["secp384r1"]}
    timeout = 0.5
    with GroupServer(lambda hello: _retry(_asked(hello)) if _asked(hello) in answered else None) as server:
        started = time.monotonic()
        results = _enumerate(server.port, "nca_ncs2", timeout)
        took = time.monotonic() - started
    by_status = {status: [item.group for item in results if item.status == status] for status in ("supported", "not_testable")}
    assert by_status["supported"] == ["secp224r1", "secp256r1", "secp384r1"]
    assert len(by_status["not_testable"]) == 16 and len(results) == 19
    assert {item.reason for item in results if item.status == "not_testable"} == {"timeout"}
    assert took < tls_probe.GROUP_PROBES_TIMEOUTS * timeout + 0.4       # 5 rounds would be 2.5 s
    assert tls_probe.GROUP_PROBES_TIMEOUTS * NativeTLSCollector().timeout == 20


def test_the_hosts_budget_still_ends_the_group_probes():
    async def go(port: int):
        async with asyncio.timeout(0.3):
            await tls_probe.enumerate_groups("127.0.0.1", port, 5.0, groups=["x25519", "secp256r1"])

    with GroupServer(lambda hello: None) as server, pytest.raises(TimeoutError):
        asyncio.run(go(server.port))


# --------------------------------------------------------------------------------------
# From the probe to the row
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("answer", "line"), [
    (("supported", "selected_29"), f"{BARRED} (NCS2-4-3-2-2): x25519 (NCS2-2-4-3)"),
    (("not_supported", "tls_alert"), None),
    (("not_testable", "timeout"), "accepted_groups (NCS2-4-3-2-2) (not observed: the probe for x25519 got no answer)"),
    (("not_testable", "malformed_alert"),
     "accepted_groups (NCS2-4-3-2-2) (not observed: the probe for x25519 got no answer)"),
])
def test_the_row_says_what_the_probe_found(tmp_path, monkeypatch, answer, line):
    import ssl

    from local_tls import against, make_identity

    async def enumerate_groups(host, port, timeout, *args, groups=None, **kwargs):
        return [
            tls_probe.ProbeResult(group, *(answer if group == "x25519" else
                                           ("supported", "") if group == "secp384r1" else ("not_supported", "tls_alert")))
            for group in groups or []
        ]

    async def negotiated(*args, **kwargs):
        return tls_probe.ProbeResult("secp384r1", "supported", "server_hello")

    monkeypatch.setattr(collectors, "enumerate_groups", enumerate_groups)
    monkeypatch.setattr(collectors, "probe_negotiated", negotiated)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(*make_identity(tmp_path))

    async def scan(port: int) -> HostFinding:
        engine = RuleEngine("nca_ncs2")
        target = Target(hostname="127.0.0.1", port=port, protocol="tls")
        return _judge(await run_probe(target, ProbeContext(engine=engine, timeout=3.0)), engine)

    finding = against(context, scan)
    assert [*_lines(finding, BARRED), *_lines(finding, "accepted_groups")] == ([line] if line else [])


def test_an_observation_without_group_probes_says_nothing():
    assert HostObservation().groups_unanswered == []
