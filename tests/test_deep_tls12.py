"""What --deep and the older-version check ask beyond the suites (0.10.0): SSLv2, the curves a
server takes on TLS 1.2, the prime and generator of an accepted DHE suite, and OCSP stapling."""
import asyncio
import datetime
import random
import socket
import ssl
import struct
import threading
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pqc_scan import probes, tls_probe
from pqc_scan.collectors import NativeTLSCollector, NoTLSOffered
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.scoring import Scorer
from pqc_scan.tls_probe import ProbeResult
from tests.local_tls import against, make_identity, scripted

FIXTURES = Path(__file__).parent / "fixtures" / "tls"
CURVES = ["secp256r1", "secp384r1", "p-521", "x25519", "x448"]
ECDHE_GCM = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
DHE_GCM = "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"


@pytest.fixture(scope="module")
def rsa_identity(tmp_path_factory) -> tuple[str, str]:
    return make_identity(tmp_path_factory.mktemp("rsa"))


@pytest.fixture(scope="module")
def p256_identity(tmp_path_factory) -> tuple[str, str]:
    folder = tmp_path_factory.mktemp("p256")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256())
    )
    (folder / "cert.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(folder / "cert.pem"), str(folder / "key.pem")


def _tls12(identity, ciphers: str = "ECDHE+AESGCM", curve: str | None = None) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*identity)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(ciphers)
    if curve:
        context.set_ecdh_curve(curve)
    return context


class Replies:
    """Answers each connection with what `reply(hello)` returns, and keeps the hellos."""

    def __init__(self, reply) -> None:
        self.reply, self.hellos = reply, []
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
                try:
                    hello = connection.recv(4096)
                    self.hellos.append(hello)
                    connection.sendall(self.reply(hello))
                except OSError:
                    continue

    def __enter__(self):
        return self

    def __exit__(self, *args) -> None:
        self.listener.close()


def _message(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def _record(kind: int, payload: bytes) -> bytes:
    return bytes([kind, 3, 3]) + len(payload).to_bytes(2, "big") + payload


HELLO = _message(2, b"\x03\x03" + bytes(32) + b"\x00\xc0\x30\x00")
CERTIFICATE = _message(11, b"\x00\x00\x05\x00\x00\x02\x30\x00")
STAPLE = _message(22, b"\x01\x00\x00\x03\x30\x01\x00")
DONE = _message(14, b"")
ALERT = _record(0x15, b"\x02\x28")
WARNING = _record(0x15, b"\x01\x70")


def _curve_reply(curve: int) -> bytes:
    return _record(0x16, HELLO + CERTIFICATE + _message(12, b"\x03" + curve.to_bytes(2, "big") + bytes(70)) + DONE)


def _offered(hello: bytes) -> list[int]:
    """The groups in a hello's supported_groups extension."""
    position = 43 + 1 + hello[43]
    position += 2 + int.from_bytes(hello[position:position + 2], "big")
    position += 1 + hello[position] + 2
    while position < len(hello):
        kind, length = struct.unpack(">HH", hello[position:position + 4])
        if kind == 10:
            return [int.from_bytes(hello[at:at + 2], "big") for at in range(position + 6, position + 4 + length, 2)]
        position += 4 + length
    raise AssertionError("no supported_groups")


# --------------------------------------------------------------------------------------
# SSLv2
# --------------------------------------------------------------------------------------

def _v2(body: bytes) -> bytes:
    return struct.pack(">H", 0x8000 | len(body)) + body


def _v2_hello(certificate: bytes = b"cert", ciphers: bytes = b"\x07\x00\xc0", version: int = 2) -> bytes:
    return _v2(b"\x04\x00\x01" + struct.pack(">HHHH", version, len(certificate), len(ciphers), 16)
               + certificate + ciphers + bytes(16))


def _ask_v2(port: int, **kwargs):
    return tls_probe.probe_tls_version("127.0.0.1", port, "SSLv2", 0.5, **kwargs)


def test_the_sslv2_hello_has_the_shape_the_protocol_gives_it():
    hello = tls_probe._sslv2_client_hello()
    assert int.from_bytes(hello[:2], "big") == 0x8000 | (len(hello) - 2)
    kind, version, ciphers, session, challenge = struct.unpack(">BHHHH", hello[2:11])
    assert (kind, version, ciphers, session, challenge) == (1, 2, 21, 0, 16)
    assert len(hello) == 11 + 21 + 16


@pytest.mark.parametrize(("reply", "accepted"), [
    (_v2_hello(), True),
    (_v2_hello(ciphers=b""), True),                     # switched on, with no cipher in common
    (_v2(b"\x00\x00\x01"), False),                      # its own error message
    (ALERT, False),
    (WARNING, False),
    (_v2_hello(version=3), None),
    (_v2_hello(ciphers=b"\x07\x00"), None),
    (_v2_hello()[:-1], None),
    (_v2(_v2_hello()[2:] + b"x"), None),                # lengths that do not fill the record
    (_v2(b""), None),
    (_record(0x15, b"\x02\x28\x00"), None),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", None),
    (_record(0x16, HELLO), None),
])
def test_what_an_answer_to_the_sslv2_hello_means(reply, accepted):
    with Replies(lambda hello: reply) as server:
        assert asyncio.run(_ask_v2(server.port)).accepted is accepted


@pytest.mark.parametrize(("steps", "accepted", "connections"), [
    (["silent"], None, 1), (["reset"], False, 2), (["close"], False, 2), (["close", "silent"], None, 2),
])
def test_sslv2_silence_is_not_a_refusal(steps, accepted, connections):
    result, seen = scripted(steps, _ask_v2)
    assert result.accepted is accepted and len(seen) == connections


def test_a_real_server_refuses_sslv2(rsa_identity):
    assert against(_tls12(rsa_identity), _ask_v2).accepted is False


def test_a_random_answer_never_breaks_the_sslv2_reader():
    rng = random.Random(1995)
    seeds = [_v2_hello(), _v2_hello(b"", b""), _v2(b"\x00\x00\x01"), ALERT]
    seen = set()

    async def read(reply: bytes):
        reader = asyncio.StreamReader()
        reader.feed_data(reply)
        reader.feed_eof()
        try:
            return await tls_probe._answered_sslv2(reader)
        except (ValueError, asyncio.IncompleteReadError) as error:
            return type(error)

    async def run():
        for _ in range(20_000):
            data = bytearray(rng.choice(seeds))
            way = rng.randrange(4)
            if way == 0:
                data = bytearray(rng.randbytes(rng.randrange(120)))
            elif way == 1:
                for _ in range(rng.randrange(1, 4)):
                    data[rng.randrange(len(data))] = rng.randrange(256)
            elif way == 2:
                data = data[:rng.randrange(len(data) + 1)]
            answer = await read(bytes(data))
            seen.add(answer)
            if answer == 2:
                assert data[0] & 0x80 and data[2] == 4 and data[5:7] == b"\x00\x02"
    asyncio.run(run())
    assert seen == {2, None, ValueError, asyncio.IncompleteReadError}


def _judge(finding: HostFinding, engine: RuleEngine) -> HostFinding:
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def _row(name: str, version: str = "TLSv1.2", picks: str = "secp384r1", level: str | None = None,
         supported: list[str] | None = None, **observations) -> HostFinding:
    suite = "TLS_AES_256_GCM_SHA384" if version == "TLSv1.3" else "ECDHE-RSA-AES256-GCM-SHA384"
    return _judge(HostFinding(
        target=Target(hostname="x.example", classification=level), tls_version=version, version=version, cipher_suite=suite,
        negotiated_group=picks, pq_status="supported", groups_supported=supported or [], observations=observations,
    ), RuleEngine(name))


def _lines(finding: HostFinding, key: str) -> list[str]:
    return [line for line in finding.rule_findings if line.split(" ")[0].rstrip(":") == key]


def test_sslv2_is_judged_as_the_other_older_versions_are():
    ism, ncs2 = (_row(name, older_versions_accepted=["SSLv2"]) for name in ("asd_ism", "nca_ncs2"))
    clean = {name: _row(name) for name in ("asd_ism", "nca_ncs2")}
    assert _lines(ncs2, "unapproved_tls_version_accepted") == ["unapproved_tls_version_accepted (NCS2-4-3-2-1): SSLv2"]
    assert ncs2.confidentiality_score == clean["nca_ncs2"].confidentiality_score + 20 and ncs2.readiness_band == 1
    assert ism.confidentiality_score == clean["asd_ism"].confidentiality_score
    assert _lines(ism, "unapproved_tls_version_accepted")


# --------------------------------------------------------------------------------------
# The curves a server takes on TLS 1.2
# --------------------------------------------------------------------------------------

def _curves(port: int, names=CURVES, timeout: float = 2.0, deadline: float = 20.0, **kwargs):
    return tls_probe.enumerate_tls12_groups("127.0.0.1", port, list(names), timeout, deadline=deadline, **kwargs)


def test_every_classical_curve_of_the_profile_is_asked_about_and_nothing_else():
    for name in ("asd_ism", "nca_ncs2"):
        asked = tls_probe.tls12_curves(RuleEngine(name).probe_groups())
        assert "secp256r1" in asked and "x25519" in asked
        assert not [group for group in asked if group.startswith("ffdhe") or "MLKEM" in group or group.endswith("tls13")]


def test_a_server_limited_to_one_curve_is_read_right(rsa_identity):
    assert against(_tls12(rsa_identity, curve="secp384r1"), _curves) == (["secp384r1"], [])


def test_a_server_that_takes_several_curves_is_read_right(rsa_identity):
    accepted, unanswered = against(_tls12(rsa_identity), _curves)
    assert {"secp256r1", "secp384r1", "x25519"} <= set(accepted) and unanswered == []


def test_an_ecdsa_server_that_wants_its_certificates_curve_listed_is_not_read_as_refusing(p256_identity):
    """OpenSSL refuses a client that does not list the certificate's own curve. Offered alone,
    X25519 looks refused; offered with P-256 behind it, it is taken."""
    context = _tls12(p256_identity)
    alone, _ = against(context, lambda port: _curves(port, ["x25519", "secp384r1", "secp256r1"]))
    accepted, unanswered = against(context, lambda port: _curves(
        port, ["x25519", "secp384r1", "secp256r1"], certificate_curve="secp256r1"))
    assert alone == ["secp256r1"]
    assert set(accepted) | set(unanswered) == {"x25519", "secp384r1", "secp256r1"} and "x25519" in accepted


def test_a_server_that_picks_its_certificates_curve_instead_gave_no_clear_answer():
    with Replies(lambda hello: _curve_reply(0x17) if 0x17 in _offered(hello) else ALERT) as server:
        found = asyncio.run(_curves(server.port, ["x25519", "secp256r1"], certificate_curve="secp256r1"))
        assert found == (["secp256r1"], ["x25519"])
        assert [_offered(hello) for hello in server.hellos] == [[0x1D], [0x17], [0x1D, 0x17]]


def test_a_server_that_took_another_curve_alone_has_really_refused_the_rest():
    with Replies(lambda hello: _curve_reply(0x18) if _offered(hello) == [0x18] else ALERT) as server:
        found = asyncio.run(_curves(server.port, ["x25519", "secp384r1"], certificate_curve="secp256r1"))
        assert found == (["secp384r1"], []) and len(server.hellos) == 2


@pytest.mark.parametrize(("reply", "found"), [
    (_curve_reply(0x1D), (["x25519"], [])),
    (WARNING + _curve_reply(0x1D), (["x25519"], [])),           # "I do not know that name", and on it goes
    (_curve_reply(0x17), ([], [])),                             # a curve nobody offered: the list was not read
    (ALERT, ([], [])),
    (_record(0x16, HELLO + CERTIFICATE + DONE), ([], ["x25519"])),
    (_record(0x16, HELLO + _message(12, b"\x01\x00\x1d")), ([], ["x25519"])),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", ([], ["x25519"])),
])
def test_what_an_answer_about_one_curve_means(reply, found):
    with Replies(lambda hello: reply) as server:
        assert asyncio.run(_curves(server.port, ["x25519"])) == found


@pytest.mark.parametrize(("steps", "found", "connections"), [
    (["silent"], ([], CURVES), 3),                              # three in a row, and the rest are not asked
    (["reset"], ([], []), 10),                                  # refused, each after one more try
])
def test_silence_stops_the_curves_and_a_reset_is_a_refusal(steps, found, connections):
    result, seen = scripted(steps, lambda port: _curves(port, timeout=0.3))
    assert result == found and len(seen) == connections


def test_the_curves_keep_to_the_deadline():
    started = time.monotonic()
    (accepted, unanswered), seen = scripted(["silent"], lambda port: _curves(port, timeout=5.0, deadline=0.5))
    assert (accepted, unanswered, len(seen)) == ([], CURVES, 1) and time.monotonic() - started < 3
    (_, unanswered), seen = scripted(["silent"], lambda port: _curves(port, deadline=-1.0))
    assert unanswered == CURVES and seen == []


def test_a_service_that_declines_starttls_leaves_the_questions_open():
    async def decline(reader, writer, protocol):
        raise NoTLSOffered("not now")

    curves, _ = scripted(["silent"], lambda port: _curves(
        port, ["x25519"], protocol="starttls:ftp", starttls_prelude=decline))
    staple, _ = scripted(["silent"], lambda port: tls_probe.probe_ocsp_stapling(
        "127.0.0.1", port, [ECDHE_GCM], 0.5, "starttls:ftp", decline))
    assert curves == ([], ["x25519"]) and staple.accepted is None


def _mutated(rng: random.Random, whole: bytes) -> bytes:
    data = bytearray(whole)
    way = rng.randrange(4)
    if way == 0:
        return rng.randbytes(rng.randrange(200))
    if way == 1:
        for _ in range(rng.randrange(1, 5)):
            data[rng.randrange(len(data))] = rng.randrange(256)
    elif way == 2:
        data = data[:rng.randrange(len(data) + 1)]
    else:                                                       # one flight over two records
        body, cut = bytes(data[5:]), rng.randrange(1, len(data) - 5)
        return _record(0x16, body[:cut]) + _record(0x16, body[cut:])
    return bytes(data)


def test_a_random_flight_never_breaks_the_curve_or_the_staple_reader():
    rng = random.Random(8422)
    curve, staple = _curve_reply(0x1D), _record(0x16, HELLO + CERTIFICATE + STAPLE + DONE)
    current = [b""]
    with Replies(lambda hello: current[0]) as server:
        for _ in range(150):
            current[0] = _mutated(rng, curve)
            accepted, unanswered = asyncio.run(_curves(server.port, ["x25519"], timeout=0.5))
            assert (accepted, unanswered) in ((["x25519"], []), ([], ["x25519"]), ([], []))
            current[0] = _mutated(rng, staple)
            assert asyncio.run(tls_probe.probe_ocsp_stapling(
                "127.0.0.1", server.port, [ECDHE_GCM], 0.5)).accepted in (True, False, None)


def test_an_accepted_curve_is_a_finding_once_and_replaces_the_note():
    plain, deep = _row("nca_ncs2"), _row("nca_ncs2", accepted_tls12_groups=["secp256r1", "x25519"])
    assert _lines(plain, "accepted_groups")
    assert not _lines(deep, "accepted_groups")
    assert _lines(deep, "unapproved_group_accepted") == [
        "unapproved_group_accepted (NCS2-4-3-2-2): secp256r1 (NCS2-2-4-3), x25519 (NCS2-2-4-3)"]
    assert deep.confidentiality_score == plain.confidentiality_score + 35
    assert deep.readiness_band == plain.readiness_band
    both = _row("nca_ncs2", "TLSv1.3", supported=["secp384r1", "x25519"], accepted_tls12_groups=["x25519"])
    assert _lines(both, "unapproved_group_accepted") == ["unapproved_group_accepted (NCS2-4-3-2-2): x25519 (NCS2-2-4-3)"]


def test_only_an_unclear_curve_that_would_be_a_finding_is_named():
    row = _row("nca_ncs2", accepted_tls12_groups=[], accepted_tls12_groups_unanswered=["x25519", "p-521"])
    assert _lines(row, "accepted_groups") == [
        "accepted_groups (NCS2-4-3-2-2) (not observed: the probe for x25519 on TLS 1.2 got no clear answer)"]
    known = _row("nca_ncs2", "TLSv1.3", supported=["x25519"], accepted_tls12_groups=[],
                 accepted_tls12_groups_unanswered=["x25519"])
    assert not _lines(known, "accepted_groups")


# --------------------------------------------------------------------------------------
# The prime and the generator
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("generator", "status"), [
    (2, "safe"), (5, "safe"), (21, "safe"), (0, "bad_generator"), (1, "bad_generator"), (22, "bad_generator"),
    (23, "bad_generator"), (24, "bad_generator"), (None, "not_observed"),
])
def test_the_generator_of_a_safe_prime(generator, status):
    collector = NativeTLSCollector(timeout=1.0, safe_prime_check=True)
    result = ProbeResult("dhe-5", "supported", dh_prime=23, dh_generator=generator)
    assert asyncio.run(collector.judge_prime(result))[0] == status


def test_an_unsafe_prime_is_named_before_its_generator():
    collector = NativeTLSCollector(timeout=1.0, safe_prime_check=True)
    result = ProbeResult("dhe-5", "supported", dh_prime=29, dh_generator=1)
    assert asyncio.run(collector.judge_prime(result)) == ("not_safe", None)
    assert asyncio.run(NativeTLSCollector(timeout=1.0).judge_prime(result)) == (None, None)
    huge = ProbeResult("dhe-9000", "supported", dh_prime=(1 << 9000) + 1, dh_generator=1)
    assert asyncio.run(collector.judge_prime(huge))[0] == "bad_generator"      # whatever the prime
    assert asyncio.run(collector.judge_prime(huge, -1.0))[0] == "bad_generator"


def test_the_generator_is_read_from_the_message_and_never_guessed():
    message = b"\x00\x02\x01\x07\x00\x01\x05\x00\x01\x09"
    assert (tls_probe._dh_prime(message), tls_probe._dh_generator(message)) == (263, 5)
    rng = random.Random(7)
    for length in range(7):
        assert tls_probe._dh_generator(message[:length]) is None
    for _ in range(5000):
        tls_probe._dh_generator(rng.randbytes(rng.randrange(40)))


def test_a_trivial_generator_costs_what_an_unsafe_prime_costs():
    plain, bad = _row("nca_ncs2", picks="dhe-3072"), _row("nca_ncs2", picks="dhe-3072", dh_prime_status="bad_generator")
    assert _lines(bad, "dh_generator_not_accepted") == ["dh_generator_not_accepted (NCS2-2-4-2-4): 3072-bit prime"]
    unsafe = _row("nca_ncs2", picks="dhe-3072", dh_prime_status="not_safe")
    assert (bad.confidentiality_score, bad.readiness_band) == (unsafe.confidentiality_score, unsafe.readiness_band)
    assert bad.confidentiality_score >= plain.confidentiality_score
    accepted = _row("nca_ncs2", dh_prime_status="not_safe", dh_prime_accepted="dhe-2048")
    assert _lines(accepted, "dh_prime_not_safe") == ["dh_prime_not_safe (NCS2-2-4-2-4): 2048-bit prime"]


# --------------------------------------------------------------------------------------
# A whole --deep row, and stapling
# --------------------------------------------------------------------------------------

def _scan(name: str, deep: bool = True):
    async def go(port):
        context = probes.ProbeContext(engine=RuleEngine(name), certificates={}, timeout=3.0, enumerate_ciphers=deep)
        return _judge(await probes.probe_tls(Target(hostname="127.0.0.1", port=port, protocol="tls"), context), context.engine)
    return go


def test_a_deep_row_reads_the_prime_the_curves_and_the_staple_under_ncs2(rsa_identity):
    context = _tls12(rsa_identity, "ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384")
    context.load_dh_params(str(FIXTURES / "dh2048.pem"))
    row = against(context, _scan("nca_ncs2"))
    seen = row.observations
    assert DHE_GCM in row.accepted_cipher_suites and row.negotiated_group != "dhe-2048"
    assert seen["dh_prime_status"] in ("safe", "not_safe") and seen["dh_prime_accepted"] == "dhe-2048"
    assert "accepted_dhe_group" not in seen                     # its size is not this profile's question
    assert "secp256r1" in [*seen["accepted_tls12_groups"], row.negotiated_group]
    assert seen["ocsp_stapled"] is False
    assert not _lines(row, "accepted_groups") and not _lines(row, "accepted_versions")


def test_the_ism_asks_about_the_curves_and_not_the_prime_or_the_staple(rsa_identity):
    seen = against(_tls12(rsa_identity), _scan("asd_ism")).observations
    assert "accepted_tls12_groups" in seen
    assert not {"dh_prime_status", "dh_prime_accepted", "ocsp_stapled"} & set(seen)


def test_a_plain_scan_asks_none_of_it(rsa_identity):
    seen = against(_tls12(rsa_identity), _scan("nca_ncs2", deep=False)).observations
    assert not {"accepted_tls12_groups", "dh_prime_accepted", "ocsp_stapled"} & set(seen)


def test_a_server_with_no_ecdhe_suite_is_not_asked_about_curves(rsa_identity, monkeypatch):
    async def never(*args, **kwargs):
        raise AssertionError("no curve can be in use")

    monkeypatch.setattr("pqc_scan.collectors.enumerate_tls12_groups", never)
    assert against(_tls12(rsa_identity, "AES256-GCM-SHA384"), _scan("nca_ncs2")).observations["accepted_tls12_groups"] == []


@pytest.mark.parametrize(("flight", "stapled"), [
    (HELLO + CERTIFICATE + STAPLE + DONE, True),
    (HELLO + CERTIFICATE + DONE, False),
    (HELLO + CERTIFICATE + _message(22, b"\x01\x00\x00\x09\x30") + DONE, None),
    (HELLO + CERTIFICATE + _message(22, b"\x01\x00\x00\x00") + DONE, None),
    (HELLO + DONE, None),
])
def test_what_counts_as_a_staple(flight, stapled):
    with Replies(lambda hello: _record(0x16, flight)) as server:
        result = asyncio.run(tls_probe.probe_ocsp_stapling("127.0.0.1", server.port, [ECDHE_GCM], 0.5))
        assert result.accepted is stapled
        assert b"\x00\x05\x00\x05\x01\x00\x00\x00\x00" in server.hellos[0]


def test_only_the_staple_question_sends_status_request(monkeypatch):
    monkeypatch.setattr(tls_probe.os, "urandom", lambda length: bytes(length))
    assert b"\x00\x05\x00\x05\x01\x00\x00\x00\x00" not in tls_probe._legacy_client_hello("example.test")
