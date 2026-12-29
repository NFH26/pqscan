"""R14: what a server still accepts below the TLS version it negotiates, and safe primes.

The local servers run on 127.0.0.1. The old versions are played by scripted servers, so no test
depends on whether this machine's OpenSSL still speaks TLS 1.0.
"""
import asyncio
import hashlib
import logging
import random
import socket
import ssl
import threading
from pathlib import Path

import pytest
from local_tls import against, make_identity, scripted

from pqc_scan import collectors, probes, profile, safe_primes, tls_probe
from pqc_scan.collectors import NativeTLSCollector, NoTLSOffered
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.safe_primes import is_safe_prime
from pqc_scan.scoring import Scorer

FIXTURES = Path(__file__).parent / "fixtures" / "tls"
KEY = "unapproved_tls_version_accepted"


@pytest.fixture(autouse=True)
def _quiet():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


@pytest.fixture(scope="module")
def identity(tmp_path_factory) -> tuple[str, str]:
    return make_identity(tmp_path_factory.mktemp("older"))


def _server(identity, low=ssl.TLSVersion.TLSv1_2, high=ssl.TLSVersion.TLSv1_3, ciphers=None, dh=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version, context.maximum_version = low, high
    if ciphers:
        context.set_ciphers(f"{ciphers}:@SECLEVEL=0")
    context.load_cert_chain(*identity)
    if dh:
        context.load_dh_params(str(FIXTURES / dh))
    return context


# --------------------------------------------------------------------------------------
# No hello that was sent before changes by a byte
# --------------------------------------------------------------------------------------

# SHA-256 of each hello as commit 350d0df built it, with the random bytes set to zero.
SENT_BEFORE = {
    "asd_ism": {
        "negotiated": "323de6174287be178ed3637841a07ee0aa8966fdce25fa121e97b8083e271066",
        "tls12_curve": "814a4a8c8fc8aeccf9746e4bc96dc364ae1584ee250fe0a16100aa06aaef495f",
        "dhe": "d60edeaf18e47850f999c5499f2c82da4b699e981148ef978a2113d6e478cc6f",
        "flight": "41c7892c8592787cd58bee8eacc54d3832266c3bc701e96a5dc5ddc10e180de6",
        "etm": "06965ccf94f96f9378c53d78324b9505d3926f563a6a7350b712a130f1260fe8",
        "legacy": "fb779d2cea018b2162b0ee51e7d03979dc74413cfeaa37ae92160b242477661e",
        "single": "61e239464abbd6fdca6eabaee9099e3b178c920517b072e33a570b77ddee0fd0",
    },
    "nca_ncs2": {
        "negotiated": "09274deb1d0a2726a748f7396d411643e12cfbc8e9478ad444c2d8d2b4bdb2dc",
        "tls12_curve": "d6e72e05d9b1e0e4c0294613ab7383aa4fa6bd36a025225d8d8a4e6388b030c3",
        "dhe": "ff9939e67cb092dfd8b4ae017cf97706288a120b3c4cb51df337ecd504c1fc92",
        "flight": "ed80a554317e12180d937d5fe5ca3e350c4db18568bf6b51a6eeb687ca723e41",
        "etm": "0ed90bd58bf8bd5af6427397d7570da958ce15daacac4d81be398ef528a9badf",
        "legacy": "fb779d2cea018b2162b0ee51e7d03979dc74413cfeaa37ae92160b242477661e",
        "single": "61e239464abbd6fdca6eabaee9099e3b178c920517b072e33a570b77ddee0fd0",
    },
}


@pytest.mark.parametrize("name", list(SENT_BEFORE))
def test_every_earlier_hello_is_byte_identical(monkeypatch, name):
    monkeypatch.setattr(tls_probe.os, "urandom", lambda length: bytes(length))
    groups = RuleEngine(name).probe_groups()
    tls12 = tls_probe._client_hello_group_codes(groups, "TLSv1.2")
    hello = tls_probe._client_hello
    # Every hello now offers more signatures. With the three it offered, nothing else differs.
    three = [0x0403, 0x0804, 0x0401]
    # 0.11.0 added Ed448 and Ed25519 behind the signatures the signature probe offered.
    offer = profile.tls12_signature_scheme_offer()
    assert offer[-2:] == [0x0808, 0x0807]
    schemes = offer[:-2] if name == "nca_ncs2" else three
    built = {
        "negotiated": hello(
            "example.test", tls_probe._client_hello_group_codes(groups, "TLSv1.3"), key_shares=[(0x1D, 32)],
            signature_schemes=three,
        ),
        "tls12_curve": hello("example.test", tls_probe._client_hello_group_codes(groups, "TLSv1.2", include_defaults=False), tls13=False, signature_schemes=three,
                             suites=[0xC02F, 0xC02B, 0xC013, 0xC014]),
        "dhe": hello("example.test", tls12, tls13=False, suites=tls_probe.tls12_dhe_suites(), signature_schemes=three),
        "flight": hello("example.test", tls12, tls13=False, suites=list(profile.tls12_fallback_suites()), signature_schemes=schemes),
        "etm": hello("example.test", tls12, tls13=False, suites=[0xC027], encrypt_then_mac=True, signature_schemes=three),
        "legacy": tls_probe._legacy_client_hello("example.test"),
        "single": tls_probe._legacy_client_hello("example.test", only=[0x000A]),
    }
    assert {key: hashlib.sha256(value).hexdigest() for key, value in built.items()} == SENT_BEFORE[name]


# --------------------------------------------------------------------------------------
# Which versions are asked about, and the hello that asks
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("name", "negotiated", "asked"), [
    ("asd_ism", "TLSv1.3", ["TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3", "SSLv2"]),
    ("asd_ism", "TLSv1.2", ["TLSv1.1", "TLSv1", "SSLv3", "SSLv2"]),
    ("nca_ncs2", "TLSv1.3", ["TLSv1.1", "TLSv1", "SSLv3", "SSLv2"]),
    ("nca_ncs2", "TLSv1.2", ["TLSv1.1", "TLSv1", "SSLv3", "SSLv2"]),
    ("nca_ncs2", None, []),
])
def test_only_older_versions_the_profile_does_not_approve_are_asked_about(name, negotiated, asked):
    approved = RuleEngine(name).rules["tls"]["approved_versions"]
    assert tls_probe.older_versions(negotiated, approved) == asked


@pytest.mark.parametrize(("version", "code"), list(tls_probe.OLDER_VERSIONS.items()))
def test_the_hello_offers_the_version_asked_about_and_nothing_newer(version, code):
    hello = tls_probe._version_client_hello("example.test", version, [0x0017])
    assert int.from_bytes(hello[3:5], "big") == len(hello) - 5
    assert int.from_bytes(hello[9:11], "big") == code
    offered = int.from_bytes(hello[44:46], "big")
    suites = [int.from_bytes(hello[46 + i:48 + i], "big") for i in range(0, offered, 2)]
    assert set(tls_probe.LEGACY_CIPHER_SUITES) <= set(suites) and len(set(suites)) == len(suites)
    assert 0x5600 not in suites            # the fallback signal would make a server refuse
    rest = hello[46 + offered:]
    assert rest[:2] == bytes([1, 0])
    assert (rest[2:] == b"") == (version == "SSLv3")
    assert b"\x00\x2b\x00" not in rest      # no supported_versions


# --------------------------------------------------------------------------------------
# What counts as an answer
# --------------------------------------------------------------------------------------

def _hello(code: int) -> bytes:
    body = code.to_bytes(2, "big") + bytes(32) + b"\x00\x00\x2f\x00"
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16" + code.to_bytes(2, "big") + len(message).to_bytes(2, "big") + message


class Replies:
    """Answers each connection with fixed bytes and closes it."""

    def __init__(self, reply: bytes) -> None:
        self.reply = reply
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                connection.recv(4096)
                connection.sendall(self.reply)


def _ask(port: int, version: str = "TLSv1", **kwargs):
    return tls_probe.probe_tls_version("127.0.0.1", port, version, 0.5, **kwargs)


WARNING = bytes([0x15, 3, 1, 0, 2, 1, 112])
FATAL = bytes([0x15, 3, 1, 0, 2, 2, 70])


@pytest.mark.parametrize(("reply", "accepted"), [
    (_hello(0x0301), True),
    (WARNING + _hello(0x0301), True),       # "I do not know that name", and then it goes on
    (_hello(0x0300), False),                # a still older version: TLS 1.0 itself is refused
    (FATAL, False),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", None),
    (b"\x16\x03\x01\x00\x06\x02\x00\x00\x02\x03\x01", None),
    (_hello(0x7F12), None),                 # names no version there is
    (bytes([0x15, 3, 1, 0, 0]), None),      # alerts that are not alerts
    (bytes([0x15, 3, 1, 0, 2, 77, 70]), None),
    (bytes([0x15, 3, 1, 0, 3, 2, 70, 0]), None),
    (bytes([0x15, 9, 1, 0, 2, 2, 70]), None),
])
def test_what_the_server_answers(reply, accepted):
    server = Replies(reply)
    try:
        assert asyncio.run(_ask(server.port)).accepted is accepted
    finally:
        server.listener.close()


@pytest.mark.parametrize(("steps", "accepted", "connections"), [
    (["alert"], False, 1),
    (["silent"], None, 1),
    (["reset"], False, 2),                  # how some servers refuse, after one more try
    (["close"], False, 2),
    (["reset", "silent"], None, 2),
])
def test_no_answer_is_not_a_refusal(steps, accepted, connections):
    result, seen = scripted(steps, _ask)
    assert result.accepted is accepted and len(seen) == connections


def test_nothing_listening_is_no_answer():
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    assert asyncio.run(_ask(port)).accepted is None


def test_a_service_that_declines_starttls_this_time_is_no_answer():
    async def decline(reader, writer, protocol):
        raise NoTLSOffered("not now")

    result, _ = scripted(["silent"], lambda port: _ask(port, protocol="starttls:ftp", starttls_prelude=decline))
    assert result.accepted is None and result.reason == "not now"


def test_a_real_server_is_read_right(identity):
    both = against(_server(identity), lambda port: _ask(port, "TLSv1.2"))
    only13 = against(_server(identity, low=ssl.TLSVersion.TLSv1_3), lambda port: _ask(port, "TLSv1.2"))
    assert (both.accepted, only13.accepted) == (True, False)


# --------------------------------------------------------------------------------------
# The row
# --------------------------------------------------------------------------------------

def _judge(finding: HostFinding, engine: RuleEngine, certificates=None) -> HostFinding:
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, certificates or {}, engine)
    scorer.assign_readiness_band(finding)
    scorer.list_validation_failures(finding)
    return finding


def _scan(name: str, deep: bool = False, timeout: float = 5.0):
    async def go(port: int):
        engine = RuleEngine(name)
        context = ProbeContext(engine=engine, timeout=timeout, enumerate_ciphers=deep)
        finding = await run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls"), context)
        return _judge(finding, engine, context.certificates)
    return go


def _tls13(name: str, accepted=None, **observations) -> HostFinding:
    return _judge(HostFinding(
        target=Target(hostname="x.example"), tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
        negotiated_group="secp384r1", pq_status="not_supported", groups_supported=["secp384r1"],
        accepted_cipher_suites=accepted or [], observations=observations,
    ), RuleEngine(name))


def _lines(finding, key: str) -> list[str]:
    return [item for item in finding.rule_findings if item.startswith(key)]


def test_under_the_ism_it_is_a_note_with_no_points_and_no_band_change(identity):
    finding = against(_server(identity), _scan("asd_ism"))
    plain = against(_server(identity, low=ssl.TLSVersion.TLSv1_3), _scan("asd_ism"))
    label = f"{KEY} (ISM-1139, informational): TLSv1.2"
    assert _lines(finding, KEY) == [label]
    assert not _lines(plain, KEY)
    assert (finding.readiness_band, finding.confidentiality_score, finding.authentication_score) == (
        plain.readiness_band, plain.confidentiality_score, plain.authentication_score)
    scorer = Scorer(RuleEngine("asd_ism"))
    assert scorer.finding_kind(label) == "note" and KEY not in scorer.breach_keys()


def test_ncs2_accepts_tls12_behind_tls13(identity):
    finding = against(_server(identity), _scan("nca_ncs2"))
    assert not _lines(finding, KEY) and "older_versions_accepted" not in finding.observations


def test_under_ncs2_it_costs_20_points_and_blocks_band_2():
    clean, old = _tls13("nca_ncs2"), _tls13("nca_ncs2", older_versions_accepted=["TLSv1"])
    assert _lines(old, KEY) == [f"{KEY} (NCS2-4-3-2-1): TLSv1"]
    assert old.confidentiality_score - clean.confidentiality_score == 20
    assert (clean.readiness_band, old.readiness_band) == (2, 1)
    assert Scorer(RuleEngine("nca_ncs2")).finding_kind(_lines(old, KEY)[0]) == "breach"


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
def test_a_version_with_no_answer_is_not_observed(name):
    clean, unheard = _tls13(name), _tls13(name, older_versions_not_observed=["TLSv1.1"])
    reference = {"asd_ism": "ISM-1139", "nca_ncs2": "NCS2-4-3-2-1"}[name]
    assert _lines(unheard, "accepted_versions") == [
        f"accepted_versions ({reference}) (not observed: the probe for TLSv1.1 got no answer)"]
    assert not _lines(unheard, KEY)
    assert (unheard.confidentiality_score, unheard.readiness_band) == (clean.confidentiality_score, clean.readiness_band)


def test_a_profile_without_the_check_asks_nothing(identity, monkeypatch):
    asked: list[str] = []

    async def record(self, target, version):
        asked.append(version)
        return False

    monkeypatch.setattr(NativeTLSCollector, "accepts_version", record)
    on = RuleEngine.check_on
    monkeypatch.setattr(RuleEngine, "check_on", lambda self, check: check != "tls.accepted_versions" and on(self, check))
    against(_server(identity), _scan("asd_ism"))
    assert asked == []


def test_a_note_may_not_be_named_by_a_band_rule():
    scoring = RuleEngine("nca_ncs2").scoring
    assert profile._version_note_problems(scoring) == []
    protocol = {key: value for key, value in scoring["confidentiality"]["protocol"].items() if key != KEY}
    broken = {**scoring, "confidentiality": {**scoring["confidentiality"], "protocol": protocol}}
    assert profile._version_note_problems(broken)


# --------------------------------------------------------------------------------------
# --deep behind TLS 1.3
# --------------------------------------------------------------------------------------

def test_deep_finds_a_weak_tls12_suite_behind_tls13(identity):
    context = _server(identity, ciphers="ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA")
    ism, ncs2 = against(context, _scan("asd_ism", deep=True)), against(context, _scan("nca_ncs2", deep=True))
    for finding in (ism, ncs2):
        assert finding.tls_version == "TLSv1.3"
        assert set(finding.accepted_cipher_suites) == {
            "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}
        assert _lines(finding, "static_rsa_key_transport_accepted")
        assert finding.readiness_band == 1 or finding.readiness_band >= 3
    assert _lines(ncs2, "unapproved_cipher_accepted") == ["unapproved_cipher_accepted (NCS2-4-3-2-2): 1 suite(s)"]


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
def test_sound_tls12_suites_behind_tls13_raise_nothing(name):
    """The TLS 1.2 suites are judged by the TLS 1.2 list, not by the one for TLS 1.3."""
    finding = _tls13(name, accepted=["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"])
    assert not _lines(finding, "unapproved_cipher_accepted") and finding.readiness_band == 2
    weak = _tls13(name, accepted=["TLS_RSA_WITH_3DES_EDE_CBC_SHA"])
    assert _lines(weak, "unapproved_cipher_accepted") and weak.readiness_band == 1


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
def test_a_server_without_tls12_is_not_offered_suites_one_by_one(identity, monkeypatch, name):
    async def never(*args, **kwargs):
        raise AssertionError("no suite should be offered")

    monkeypatch.setattr(probes, "enumerate_cipher_suites", never)
    finding = against(_server(identity, low=ssl.TLSVersion.TLSv1_3), _scan(name, deep=True))
    assert finding.tls_version == "TLSv1.3" and not _lines(finding, "accepted_suites")


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
def test_when_the_tls12_question_gets_no_answer_the_deep_check_is_not_observed(identity, monkeypatch, name):
    async def silent(self, target, version):
        return None if version == "TLSv1.2" else False

    async def never(*args, **kwargs):
        raise AssertionError("no suite should be offered")

    monkeypatch.setattr(NativeTLSCollector, "accepts_version", silent)
    monkeypatch.setattr(probes, "enumerate_cipher_suites", never)
    finding = against(_server(identity), _scan(name, deep=True))
    assert _lines(finding, "accepted_suites") == ["accepted_suites (not observed: the TLS 1.2 probe got no answer)"]


# --------------------------------------------------------------------------------------
# Safe primes
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("number", "safe"), [
    (5, True), (7, True), (11, True), (23, True), (47, True), (2879, True),
    (13, False), (29, False),               # primes, and half of p - 1 is not
    (9, False), (15, False), (1, False), (0, False), (22, False),
    (561, False), (2047, False),            # composites that fool a fixed base
])
def test_small_numbers(number, safe):
    assert is_safe_prime(number) is safe


def test_every_small_number_agrees_with_trial_division():
    def prime(n):
        return n > 1 and all(n % d for d in range(2, int(n ** 0.5) + 1))
    for number in range(5, 3000):
        assert is_safe_prime(number) is (prime(number) and prime((number - 1) // 2)), number


def _named_prime(family: str, bits: int, offset: int) -> int:
    """The formula of RFC 3526 (pi) and RFC 7919 (e)."""
    guard = bits - 130 + 64
    if family == "ffdhe":
        total, term, index = 0, 1 << guard, 1
        while term:
            total += term
            term //= index
            index += 1
    else:
        def arctan(inverse):
            term = (1 << guard) // inverse
            total, odd, sign = term, 3, -1
            while term:
                term //= inverse * inverse
                total += sign * (term // odd)
                odd, sign = odd + 2, -sign
            return total
        total = 4 * (4 * arctan(5) - arctan(239))
    return (1 << bits) - (1 << (bits - 64)) - 1 + (((total >> 64) + offset) << 64)


NAMED = {
    "modp_1536": 741804, "modp_2048": 124476, "modp_3072": 1690314, "modp_4096": 240904,
    "modp_6144": 929484, "modp_8192": 4743158, "ffdhe2048": 560316, "ffdhe3072": 2625351,
    "ffdhe4096": 5736041, "ffdhe6144": 15705020, "ffdhe8192": 10965728,
}


def test_the_digests_are_of_the_primes_the_rfcs_define():
    built = {}
    for name, offset in NAMED.items():
        family, bits = ("ffdhe", int(name[5:])) if name.startswith("ffdhe") else ("modp", int(name[5:]))
        number = _named_prime(family, bits, offset)
        built[name] = hashlib.sha256(number.to_bytes(bits // 8, "big")).hexdigest()
    assert built == profile.common()["safe_primes"]


def test_a_named_prime_is_recognised_without_a_test(monkeypatch):
    monkeypatch.setattr(safe_primes, "_probably_prime", lambda *args: pytest.fail("tested"))
    assert is_safe_prime(_named_prime("ffdhe", 8192, NAMED["ffdhe8192"])) is True


def test_a_named_prime_passes_the_test_too(monkeypatch):
    monkeypatch.setattr(profile, "safe_prime_digests", lambda: frozenset())
    assert is_safe_prime(_named_prime("modp", 2048, NAMED["modp_2048"])) is True


def test_a_number_too_big_to_test_is_unknown():
    number = random.Random(14).getrandbits(safe_primes.MAX_TESTED_BITS + 8) | 1 | 1 << (safe_primes.MAX_TESTED_BITS + 7)
    assert is_safe_prime(number) is None


@pytest.mark.parametrize(("dh", "status"), [("dh2048.pem", "not_safe"), ("dh1024.pem", "safe")])
def test_a_real_servers_prime_is_judged_under_ncs2_only(identity, dh, status):
    context = _server(identity, high=ssl.TLSVersion.TLSv1_2, ciphers="DHE-RSA-AES256-GCM-SHA384", dh=dh)
    ncs2 = against(context, _scan("nca_ncs2"))
    assert ncs2.observations["dh_prime_status"] == status
    assert _lines(ncs2, "dh_prime") == (["dh_prime_not_safe (NCS2-2-4-2-4): 2048-bit prime"] if status == "not_safe" else [])


def test_the_ism_never_tests_a_prime(identity, monkeypatch):
    monkeypatch.setattr(collectors, "is_safe_prime", lambda *args: pytest.fail("tested"))
    context = _server(identity, high=ssl.TLSVersion.TLSv1_2, ciphers="DHE-RSA-AES256-GCM-SHA384", dh="dh2048.pem")
    finding = against(context, _scan("asd_ism"))
    assert finding.negotiated_group == "dhe-2048"
    assert not _lines(finding, "dh_prime") and "dh_prime_status" not in finding.observations


def _dhe(**observations) -> HostFinding:
    return _judge(HostFinding(
        target=Target(hostname="x.example", criticality="low"), tls_version="TLSv1.2",
        cipher_suite="DHE-RSA-AES256-GCM-SHA384", negotiated_group="dhe-3072", pq_status="not_supported",
        observations=observations,
    ), RuleEngine("nca_ncs2"))


def test_an_unsafe_prime_costs_20_points_and_is_a_breach_and_moves_no_band():
    safe, unsafe = _dhe(dh_prime_status="safe"), _dhe(dh_prime_status="not_safe")
    assert "dh_prime_not_safe (NCS2-2-4-2-4): 3072-bit prime (+20)" in unsafe.confidentiality_explanation
    assert (safe.confidentiality_score, unsafe.confidentiality_score) == (77, 91)      # 110 and 130, times 0.7
    assert safe.readiness_band == unsafe.readiness_band == 1
    assert Scorer(RuleEngine("nca_ncs2")).finding_kind("dh_prime_not_safe (NCS2-2-4-2-4): 3072-bit prime") == "breach"


def test_a_prime_that_was_not_judged_is_not_observed(identity, monkeypatch):
    monkeypatch.setattr(collectors, "is_safe_prime", lambda *args: None)
    context = _server(identity, high=ssl.TLSVersion.TLSv1_2, ciphers="DHE-RSA-AES256-GCM-SHA384", dh="dh2048.pem")
    finding = against(context, _scan("nca_ncs2"))
    assert _lines(finding, "dh_prime") == [
        "dh_prime (NCS2-2-4-2-4) (not observed: a 2048-bit prime of no known group is too big to test)"]


# --------------------------------------------------------------------------------------
# Malformed, truncated and oversized input. A seeded loop, so a failure can be repeated.
# --------------------------------------------------------------------------------------

def _record(kind: int, payload: bytes) -> bytes:
    return bytes([kind, 3, 1]) + len(payload).to_bytes(2, "big") + payload


def _read(reply: bytes, then_close: bool = True):
    """What the version reader makes of these bytes, or the error probe_tls_version expects."""
    async def go():
        reader = asyncio.StreamReader()
        reader.feed_data(reply)
        if then_close:
            reader.feed_eof()
        try:
            return await asyncio.wait_for(tls_probe._answered_version(reader), 5)
        except (ValueError, asyncio.IncompleteReadError) as error:
            return type(error)
    return asyncio.run(go())


def _mutated(rng: random.Random, seeds: list[bytes]) -> bytes:
    data = bytearray(rng.choice(seeds))
    way = rng.randrange(5)
    if way == 0:
        return rng.randbytes(rng.randrange(200))
    if way == 1:
        for _ in range(rng.randrange(1, 5)):
            data[rng.randrange(len(data))] = rng.randrange(256)
    elif way == 2:                          # a length that does not fit what follows
        return bytes([rng.choice([0x15, 0x16]), 3, 1]) + rng.choice([0, 1, 2, 3, 16384, 65535]).to_bytes(2, "big") + (
            rng.randbytes(rng.randrange(60)))
    elif way == 3:
        data = data[:rng.randrange(len(data) + 1)] + rng.randbytes(rng.randrange(20))
    else:                                   # the same bytes, cut into other records
        body, cut = bytes(data[5:]), rng.randrange(1, len(data) - 5)
        return _record(data[0], body[:cut]) + _record(data[0], body[cut:])
    return bytes(data)


def test_a_random_reply_never_breaks_the_version_reader():
    """Only the two errors the probe turns into "no answer" come out, whatever the server sends,
    and an answer needs a whole hello or a whole alert."""
    rng = random.Random(1414)
    seeds = [_hello(0x0301), _hello(0x0300), WARNING + _hello(0x0301), FATAL]
    seen = set()
    for _ in range(4000):
        reply = _mutated(rng, seeds)
        answer = _read(reply)
        seen.add(answer)
        if answer is None:
            assert any(bytes([0x15, 3]) == reply[i:i + 2] and reply[i + 3:i + 5] == b"\x00\x02" for i in range(len(reply)))
        elif isinstance(answer, int):
            assert answer in tls_probe.OLDER_VERSIONS.values() and len(reply) >= 5 + 4 + 38
    assert {None, 0x0301, 0x0300, ValueError, asyncio.IncompleteReadError} <= seen


@pytest.mark.parametrize("whole", [_hello(0x0301), FATAL])
def test_a_reply_cut_short_is_never_an_answer(whole):
    for length in range(1, len(whole)):
        assert _read(whole[:length]) is ValueError, length


@pytest.mark.parametrize("reply", [
    _record(0x16, b"\x02\xff\xff\xff" + bytes(60000)),     # a hello that says it is 16 MB
    _record(0x16, b"") * 5000,                               # records with nothing in them
    WARNING * 5000,
    _record(0x16, b"\x02") + _record(0x16, b"") * 5000,
], ids=lambda reply: f"{reply[:4].hex()}-{len(reply)}-bytes")
def test_an_endless_reply_is_given_up_on(reply):
    """The connection stays open, so only the reader's own limits can end this."""
    assert _read(reply, then_close=False) is ValueError


@pytest.mark.parametrize("reply", [_hello(0x0301)[:-1], WARNING * 5000, random.Random(3).randbytes(200_000)],
                         ids=lambda reply: f"{reply[:4].hex()}-{len(reply)}-bytes")
def test_a_bad_reply_on_a_real_connection_is_no_answer(reply):
    server = Replies(reply)
    try:
        assert asyncio.run(_ask(server.port)).accepted is not True
    finally:
        server.listener.close()


def test_a_random_key_exchange_never_breaks_the_prime_reader():
    rng = random.Random(2048)
    for _ in range(20_000):
        body = rng.choice([0, 1, 2, 64, 128, 65535]).to_bytes(2, "big") + rng.randbytes(rng.randrange(140))
        body = body[:rng.randrange(len(body) + 1)]
        try:
            prime = tls_probe._dh_prime(body)
        except ValueError:
            continue
        size = int.from_bytes(body[:2], "big")
        assert prime > 0 and size and prime == int.from_bytes(body[2:2 + size], "big")


def test_a_random_number_is_judged_without_an_error():
    rng = random.Random(4096)
    for _ in range(3000):
        assert is_safe_prime(rng.getrandbits(rng.randrange(1, 200))) in (True, False)


def test_a_random_dhe_flight_never_breaks_the_probe():
    """Through the socket: whatever comes back, a prime is there only with its group."""
    rng = random.Random(25)
    key_exchange = b"\x01\x00" + rng.randbytes(256)
    suite = tls_probe.tls12_dhe_suites()[0].to_bytes(2, "big")
    hello = b"\x03\x03" + bytes(32) + b"\x00" + suite + b"\x00"
    good = _record(0x16, b"\x02" + len(hello).to_bytes(3, "big") + hello
                   + b"\x0c" + len(key_exchange).to_bytes(3, "big") + key_exchange)
    server = Replies(good)

    async def probe():
        return await tls_probe.probe_dhe_modulus("127.0.0.1", server.port, 0.5)
    try:
        assert asyncio.run(probe()).dh_prime == int.from_bytes(key_exchange[2:], "big")
        for _ in range(150):
            server.reply = _mutated(rng, [good])
            result = asyncio.run(probe())
            assert (result.dh_prime is None) == (result.group is None)
    finally:
        server.listener.close()


class NoMath(int):
    """A number that fails the test as soon as anything works with its value."""

    def _refuse(self, *args):
        pytest.fail("primality work on a number over the cap")

    __sub__ = __floordiv__ = __pow__ = __rpow__ = __mul__ = _refuse

    def __mod__(self, other):
        return int(self) % other if other == 2 else self._refuse()


@pytest.mark.parametrize("bits", [4097, 8192, 8 * 65535])
def test_the_cap_comes_before_any_primality_work(monkeypatch, bits):
    monkeypatch.setattr(safe_primes, "pow", lambda *args: pytest.fail("primality work"), raising=False)
    monkeypatch.setattr(safe_primes, "_probably_prime", lambda *args: pytest.fail("primality work"))
    assert is_safe_prime(NoMath((1 << bits) - 1)) is None


def test_the_largest_size_under_the_cap_is_tested(monkeypatch):
    tested = []
    monkeypatch.setattr(safe_primes, "_probably_prime", lambda number, stop: tested.append(number) or False)
    number = (1 << safe_primes.MAX_TESTED_BITS) - 5      # 3 does not divide it, and its half is odd
    assert is_safe_prime(number) is False and tested == [(number - 1) // 2]


def test_a_stopped_test_gives_no_verdict_and_does_no_more_math(monkeypatch):
    stop, steps = threading.Event(), []

    def step(*args):
        steps.append(args)
        stop.set()
        return 1                            # what a prime gives
    monkeypatch.setattr(safe_primes, "pow", step, raising=False)
    assert is_safe_prime((1 << 4096) - 5, stop) is None and len(steps) == 1


def _waits_for_stop(started: threading.Event, ended: threading.Event):
    def slow(number, stop):
        started.set()
        if stop.wait(20):
            ended.set()
    return slow


def test_a_slow_prime_test_is_not_observed_and_the_host_keeps_its_results(identity, monkeypatch):
    started, ended = threading.Event(), threading.Event()
    monkeypatch.setattr(collectors, "is_safe_prime", _waits_for_stop(started, ended))
    context = _server(identity, high=ssl.TLSVersion.TLSv1_2, ciphers="DHE-RSA-AES256-GCM-SHA384", dh="dh2048.pem")
    finding = against(context, _scan("nca_ncs2", timeout=0.5))
    assert finding.not_testable_reason is None and finding.negotiated_group == "dhe-2048"
    assert _lines(finding, "dh_prime") == [
        "dh_prime (NCS2-2-4-2-4) (not observed: the test of a 2048-bit prime did not end in 0.5s)"]
    assert started.is_set() and ended.wait(5)


def test_the_prime_thread_ends_with_the_hosts_budget(monkeypatch):
    """The host's budget ends the wait, and the thread stops too instead of finishing its math."""
    started, ended = threading.Event(), threading.Event()
    monkeypatch.setattr(collectors, "is_safe_prime", _waits_for_stop(started, ended))

    async def probe(target, context):
        sent = tls_probe.ProbeResult("dhe-4096", "supported", dh_prime=(1 << 4096) - 5)
        await NativeTLSCollector(timeout=30, safe_prime_check=True)._judge_prime(sent)

    monkeypatch.setattr(probes, "_run_probe", probe)
    context = ProbeContext(engine=RuleEngine("nca_ncs2"), timeout=0.3, host_budget_multiplier=1.0)
    finding = asyncio.run(run_probe(Target(hostname="127.0.0.1", port=1, protocol="tls"), context))
    assert finding.not_testable_reason == "timeout"
    assert started.is_set() and ended.wait(5)


def test_primes_are_tested_one_at_a_time(monkeypatch):
    running, most = [], []

    def test(number, stop):
        running.append(number)
        most.append(len(running))
        stop.wait(0.02)
        running.pop()
        return True
    monkeypatch.setattr(collectors, "is_safe_prime", test)
    collector = NativeTLSCollector(safe_prime_check=True)
    sent = tls_probe.ProbeResult("dhe-2048", "supported", dh_prime=23)

    async def several():
        return await asyncio.gather(*(collector._judge_prime(sent) for _ in range(8)))
    assert asyncio.run(several()) == [("safe", None)] * 8 and max(most) == 1
