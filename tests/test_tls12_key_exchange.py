"""Below TLS 1.3, a server on RSA key transport or finite-field DHE names no group.

Both used to come back as key exchange "unknown" and were reported as not measured, which
hid the servers a readiness report most needs to name. RSA key transport is settled by the
cipher suite. A DHE server's modulus is on the wire and is measured.

The servers here are real TLS servers on 127.0.0.1, so the bytes the probe reads are the
bytes OpenSSL sends. Nothing leaves the machine.
"""
import asyncio
import datetime
import ssl
import struct
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from local_tls import against

from pqc_scan import collectors, profile, tls_probe
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.scoring import Scorer

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "tls"


@pytest.fixture
def dummy_engine() -> RuleEngine:
    return RuleEngine("asd_ism")


# --------------------------------------------------------------------------------------
# What a cipher suite says about the key exchange
# --------------------------------------------------------------------------------------

def test_the_suite_patterns_agree_with_openssl_on_every_suite_it_knows():
    """OpenSSL says what key exchange each of its suites uses. The patterns in common.yaml
    are checked against that list, so this is not one reading of a name checked by another."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    expected = {"kx-rsa": "rsa_key_transport", "kx-dhe": "dhe", "kx-ecdhe": "ecdhe"}
    checked = 0
    for cipher in context.get_ciphers():
        if cipher["kea"] == "kx-any":          # TLS 1.3: the suite names no key exchange
            assert profile.suite_key_exchange(cipher["name"], "TLSv1.3") is None
            continue
        want = "anonymous" if cipher["auth"] == "auth-null" else expected.get(cipher["kea"], "other")
        got = profile.suite_key_exchange(cipher["name"], "TLSv1.2")
        assert got is not None and got[0] == want, (cipher["name"], cipher["kea"], got)
        checked += 1
    assert checked > 100


@pytest.mark.parametrize(("suite", "kind", "group"), [
    ("TLS_RSA_WITH_AES_256_GCM_SHA384", "rsa_key_transport", "rsa_kx"),
    ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "rsa_key_transport", "rsa_kx"),
    ("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "rsa_key_transport", "rsa_kx"),
    ("AES256-GCM-SHA384", "rsa_key_transport", "rsa_kx"),
    ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "dhe", None),
    ("DHE-RSA-AES256-GCM-SHA384", "dhe", None),
    ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ecdhe", None),
    ("TLS_DH_anon_WITH_AES_256_GCM_SHA384", "anonymous", None),
    ("TLS_ECDH_anon_WITH_AES_256_CBC_SHA", "anonymous", None),
    ("TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384", "other", None),
    ("TLS_DH_RSA_WITH_AES_256_GCM_SHA384", "other", None),
    ("TLS_PSK_WITH_AES_256_GCM_SHA384", "other", None),
])
def test_iana_and_openssl_spellings_are_both_read(suite, kind, group):
    assert profile.suite_key_exchange(suite, "TLSv1.2") == (kind, group)


@pytest.mark.parametrize("version", ["TLSv1.3", None, ""])
def test_a_suite_says_nothing_about_the_key_exchange_on_tls_1_3_or_with_no_version(version):
    assert profile.suite_key_exchange("TLS_AES_256_GCM_SHA384", version) is None
    assert profile.suite_key_exchange(None, "TLSv1.2") is None


def test_the_dhe_suites_offered_are_dhe_suites_by_openssls_own_table():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.set_ciphers("ALL:@SECLEVEL=0")
    by_code = {cipher["id"] & 0xFFFF: cipher for cipher in context.get_ciphers()}
    for code in profile.tls12_dhe_suites():
        assert by_code[code]["kea"] == "kx-dhe" and by_code[code]["auth"] == "auth-rsa", hex(code)


# --------------------------------------------------------------------------------------
# How a profile judges a modulus that has a size and no name
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("group", "classification"), [
    ("dhe-512", "NOT_APPROVED"),
    ("dhe-1024", "NOT_APPROVED"),
    ("dhe-2047", "NOT_APPROVED"),
    ("dhe-2048", "NOT_APPROVED_AFTER_2030"),
    ("dhe-3000", "NOT_APPROVED_AFTER_2030"),
    ("dhe-3072", "NOT_APPROVED_AFTER_2030"),
    ("dhe-8192", "NOT_APPROVED_AFTER_2030"),
    ("DHE-2048", "NOT_APPROVED_AFTER_2030"),
])
def test_a_measured_modulus_is_judged_by_its_size_under_the_ism(dummy_engine, group, classification):
    """ISM-0472: a modulus of at least 2048 bits. Below it the group is rejected. At or above
    it the group stands where the ISM profile puts the named group of that size."""
    assert dummy_engine.classify_key_exchange(group) == classification


def test_a_profile_that_names_no_finite_field_group_does_not_pass_one(dummy_engine):
    """Missing data is never a pass: with no named group to stand beside, the answer is the
    profile's unknown classification."""
    engine = RuleEngine()
    engine.rules = dict(engine.rules)
    engine.rules["key_exchange_groups"] = {
        name: [group for group in groups if not group.lower().startswith("ffdhe")]
        for name, groups in engine.rules["key_exchange_groups"].items()
    }
    assert engine.classify_key_exchange("dhe-4096") == engine.unknown_class
    assert engine.classify_key_exchange("dhe-1024") == "NOT_APPROVED"      # the minimum still applies


def test_a_modulus_smaller_than_every_named_group_is_not_passed_without_a_minimum():
    engine = RuleEngine()
    engine.rules = dict(engine.rules)
    engine.rules["key_sizes"] = {name: value for name, value in engine.rules["key_sizes"].items() if name != "DH"}
    assert engine.classify_key_exchange("dhe-1024") == engine.unknown_class
    assert engine.classify_key_exchange("dhe-2048") == "NOT_APPROVED_AFTER_2030"


@pytest.mark.parametrize("name", ["dhe-", "dhe-abc", "dhe-2048x", "xdhe-2048"])
def test_only_the_exact_measured_form_is_read_as_a_modulus(dummy_engine, name):
    assert dummy_engine.classify_key_exchange(name) == dummy_engine.unknown_class


# --------------------------------------------------------------------------------------
# Reading the server's flight
# --------------------------------------------------------------------------------------

def _message(message_type: int, body: bytes) -> bytes:
    return bytes([message_type]) + len(body).to_bytes(3, "big") + body


def _records(data: bytes, size: int) -> bytes:
    return b"".join(
        bytes([0x16]) + struct.pack(">HH", 0x0303, len(data[at:at + size])) + data[at:at + size]
        for at in range(0, len(data), size)
    )


def _reader(data: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return reader


async def _collect(data: bytes) -> list[tuple[int, bytes]]:
    """The messages up to ServerHelloDone, where a real reader stops too."""
    messages = []
    async for kind, body in tls_probe._handshake_messages(_reader(data)):
        messages.append((kind, body))
        if kind == 14:
            break
    return messages


@pytest.mark.parametrize("record_size", [100, 1000, 4096, 16384])
def test_a_message_split_across_records_is_put_back_together(record_size):
    flight = _message(2, b"h" * 70) + _message(11, b"c" * 5000) + _message(12, b"k" * 300) + _message(14, b"")
    messages = asyncio.run(_collect(_records(flight, record_size)))
    assert [(kind, len(body)) for kind, body in messages] == [(2, 70), (11, 5000), (12, 300), (14, 0)]


def test_a_message_header_split_across_records_is_put_back_together():
    flight = _message(2, b"h" * 5) + _message(12, b"k" * 9) + _message(14, b"")
    messages = asyncio.run(_collect(_records(flight, 1)))
    assert [(kind, len(body)) for kind, body in messages] == [(2, 5), (12, 9), (14, 0)]


def test_an_alert_ends_the_flight():
    alert = bytes([0x15]) + struct.pack(">HH", 0x0303, 2) + bytes([2, 40])
    assert asyncio.run(_collect(alert)) == []


def test_a_server_cannot_feed_the_reader_for_ever():
    endless = _records(_message(11, b"c" * (tls_probe.MAX_FLIGHT_BYTES + 10)), 16384)
    with pytest.raises(ValueError, match="tls12_flight_too_large"):
        asyncio.run(_collect(endless))
    drip = _records(_message(11, b"c" * (tls_probe.MAX_FLIGHT_RECORDS + 10)), 1)
    with pytest.raises(ValueError, match="tls12_flight_too_long"):
        asyncio.run(_collect(drip))


def test_the_modulus_size_is_the_size_of_the_number_not_of_the_field():
    prime = (1 << 2047) | 1
    body = struct.pack(">H", 256) + prime.to_bytes(256, "big") + b"rest"
    assert tls_probe._dh_modulus_bits(body) == 2048
    # A field padded with leading zeros is still only as strong as the number inside it.
    padded = struct.pack(">H", 256) + ((1 << 1023) | 1).to_bytes(256, "big")
    assert tls_probe._dh_modulus_bits(padded) == 1024


@pytest.mark.parametrize("body", [b"", b"\x01", struct.pack(">H", 0), struct.pack(">H", 256) + b"\xff" * 10,
                                  struct.pack(">H", 4) + bytes(4)])
def test_a_broken_server_key_exchange_is_an_error_not_a_size(body):
    with pytest.raises(ValueError):
        tls_probe._dh_modulus_bits(body)


# --------------------------------------------------------------------------------------
# Against real TLS 1.2 servers on this machine
# --------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def server_identity(tmp_path_factory) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    folder = tmp_path_factory.mktemp("tls12")
    (folder / "cert.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    return str(folder / "cert.pem"), str(folder / "key.pem")


def _server_context(identity: tuple[str, str], ciphers: str, dh_params: str | None = None) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(f"{ciphers}:@SECLEVEL=0")
    context.load_cert_chain(*identity)
    if dh_params:
        context.load_dh_params(str(FIXTURES / dh_params))
    return context


def _scan(port: int, engine: RuleEngine | None = None):
    engine = engine or RuleEngine()

    async def go():
        context = ProbeContext(engine=engine, timeout=5.0)
        finding = await run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls"), context)
        scorer = Scorer(engine)
        scorer.calculate_scores(finding, context.certificates, engine)
        scorer.assign_readiness_band(finding)
        return finding

    return go()


@pytest.mark.parametrize(("dh_params", "group"), [("dh2048.pem", "dhe-2048"), ("dh1024.pem", "dhe-1024")])
def test_the_modulus_of_a_real_dhe_server_is_read_off_the_wire(server_identity, dh_params, group):
    context = _server_context(server_identity, "DHE-RSA-AES256-GCM-SHA384", dh_params)
    result = against(context, lambda port: tls_probe.probe_dhe_modulus("127.0.0.1", port, 5.0))
    assert (result.group, result.status) == (group, "supported")


def test_a_server_with_no_dhe_suite_gives_no_modulus(server_identity):
    context = _server_context(server_identity, "ECDHE-RSA-AES256-GCM-SHA384")
    result = against(context, lambda port: tls_probe.probe_dhe_modulus("127.0.0.1", port, 5.0))
    assert result.group is None and result.status != "supported"


def test_a_dhe_only_server_is_scored_not_hidden(server_identity):
    context = _server_context(server_identity, "DHE-RSA-AES256-GCM-SHA384", "dh2048.pem")
    finding = against(context, _scan)
    assert (finding.tls_version, finding.cipher_suite) == ("TLSv1.2", "DHE-RSA-AES256-GCM-SHA384")
    assert finding.negotiated_group == "dhe-2048"
    assert finding.pq_readiness == "classical_only"
    assert finding.confidentiality_score is not None
    assert "key exchange dhe-2048 -> NOT_APPROVED_AFTER_2030" in finding.confidentiality_explanation
    assert finding.readiness_band == 1          # TLS 1.2 is behind today under the ISM
    assert not any(item.startswith("key_exchange_not_approved") for item in finding.rule_findings)


def test_a_static_rsa_only_server_is_scored_not_hidden(server_identity):
    context = _server_context(server_identity, "AES256-GCM-SHA384")
    finding = against(context, _scan)
    # How the server is reached depends on the Python build. One whose default cipher list
    # has RSA key transport completes the normal handshake. One without it (python.org, uv)
    # only gets in through the permissive retry, which reports the version as the most the
    # server supports. Either way the key exchange is named and the host is scored.
    assert (finding.tls_version or finding.max_supported_tls) == "TLSv1.2"
    assert finding.cipher_suite == "AES256-GCM-SHA384"
    assert finding.negotiated_group == "rsa_kx"
    assert finding.pq_readiness == "classical_only"
    assert finding.confidentiality_score == 100
    assert any(item.startswith("no_forward_secrecy") for item in finding.rule_findings)
    assert finding.readiness_band is not None


def test_a_static_rsa_server_has_no_handshake_signature_to_observe(server_identity):
    context = _server_context(server_identity, "AES256-GCM-SHA384")
    engine = RuleEngine("nca_ncs2")
    finding = against(context, lambda port: _scan(port, engine))
    assert finding.observations["tls_signature_scheme_status"] == "not_applicable"
    assert not any("tls_signature_scheme (NCS2-2-4-1-7) (not observed" in item for item in finding.rule_findings)
    assert "tls_signature_not_accepted" not in finding.validation_failures


def test_tls12_signature_probe_runs_only_for_profiles_that_check_it(server_identity, monkeypatch):
    calls = []

    async def signature_flight(host, port, suites, *args, **kwargs):
        calls.append(kwargs.get("collect_signature", False))
        return tls_probe.FlightResult(
            "supported", version="TLSv1.2", suite=suites[0],
            signature_scheme=0x0804, signature_scheme_status="observed",
        )

    monkeypatch.setattr(collectors, "probe_tls12_flight", signature_flight)
    context = _server_context(server_identity, "ECDHE-RSA-AES128-GCM-SHA256")
    ism = against(context, lambda port: _scan(port, RuleEngine("asd_ism")))
    assert calls == []
    assert "tls_signature_scheme_status" not in ism.observations

    ncs2 = against(context, lambda port: _scan(port, RuleEngine("nca_ncs2")))
    assert calls == [True]
    assert ncs2.observations["tls_signature_scheme_status"] == "observed"


def test_an_ecdhe_server_is_measured_exactly_as_before(server_identity):
    context = _server_context(server_identity, "ECDHE-RSA-AES128-GCM-SHA256")
    finding = against(context, _scan)
    assert finding.negotiated_group in ("x25519", "secp256r1", "secp384r1")
    assert finding.confidentiality_score is not None


# --------------------------------------------------------------------------------------
# The same server gets the same answer on every Python build
# --------------------------------------------------------------------------------------
#
# python.org and uv builds offer Python's own cipher list, which has no RSA key transport.
# Many Linux system builds offer OpenSSL's list, which has. A TLS 1.2 server that only does
# RSA key transport therefore completed the handshake on one and was refused on the other,
# where it was only reached by the permissive retry and reported as obsolete TLS, band 0.

def _summary(finding) -> dict:
    return {
        "version": finding.tls_version, "most": finding.max_supported_tls, "suite": finding.cipher_suite,
        "group": finding.negotiated_group, "obsolete": finding.obsolete_tls_only,
        "readiness": finding.pq_readiness, "band": finding.readiness_band,
        "confidentiality": finding.confidentiality_score, "authentication": finding.authentication_score,
        "findings": sorted(finding.rule_findings), "validation": sorted(finding.validation_failures),
        "certificates": list(finding.certificate_fingerprints), "errors": list(finding.handshake_errors),
    }


def _on_openssls_list(monkeypatch) -> None:
    """Make this Python offer OpenSSL's default cipher list, as a system build does."""
    real = ssl.create_default_context

    def with_openssl_defaults(*args, **kwargs):
        context = real(*args, **kwargs)
        context.set_ciphers("DEFAULT")
        return context

    monkeypatch.setattr(ssl, "create_default_context", with_openssl_defaults)


def _offers_rsa_key_transport() -> bool:
    return any(cipher["kea"] == "kx-rsa" for cipher in ssl.create_default_context().get_ciphers())


def test_an_rsa_only_server_gets_the_same_result_on_both_kinds_of_build(server_identity, monkeypatch):
    context = _server_context(server_identity, "AES256-GCM-SHA384")

    # A build on Python's own list: no RSA key transport on offer, so the raw ClientHello
    # has to reach the server. Forced here, so the test means the same on every machine.
    real = ssl.create_default_context

    def with_pythons_list(*args, **kwargs):
        made = real(*args, **kwargs)
        made.set_ciphers("ECDH+AESGCM:ECDH+CHACHA20:ECDH+AES:DHE+AES:!aNULL:!eNULL:!aDSS:!SHA1:!AESCCM")
        return made

    monkeypatch.setattr(ssl, "create_default_context", with_pythons_list)
    assert not _offers_rsa_key_transport()
    refused_build = _summary(against(context, _scan))

    monkeypatch.setattr(ssl, "create_default_context", real)
    _on_openssls_list(monkeypatch)
    assert _offers_rsa_key_transport()
    native_build = _summary(against(context, _scan))

    assert refused_build == native_build
    assert refused_build["version"] == "TLSv1.2" and refused_build["suite"] == "AES256-GCM-SHA384"
    assert refused_build["group"] == "rsa_kx" and refused_build["obsolete"] is False
    assert refused_build["band"] == 1 and refused_build["confidentiality"] == 100
    assert refused_build["validation"] == ["self_signed"]          # the chain was still checked
    assert len(refused_build["certificates"]) == 1 and refused_build["errors"] == []
    assert any(item.startswith("no_forward_secrecy") for item in refused_build["findings"])
    assert any(item.startswith("key_exchange_not_approved") for item in refused_build["findings"])


@pytest.mark.parametrize("suite", ["AES128-GCM-SHA256", "AES256-SHA256", "AES128-SHA"])
def test_each_rsa_key_transport_suite_is_reached_and_named_as_openssl_names_it(server_identity, suite):
    finding = against(_server_context(server_identity, suite), _scan)
    assert (finding.tls_version, finding.cipher_suite, finding.negotiated_group) == ("TLSv1.2", suite, "rsa_kx")
    assert finding.obsolete_tls_only is False and finding.readiness_band == 1


def test_the_raw_flight_reads_version_suite_and_chain(server_identity):
    context = _server_context(server_identity, "AES256-GCM-SHA384")
    suites = list(profile.tls12_fallback_suites())
    result = against(context, lambda port: tls_probe.probe_tls12_flight("127.0.0.1", port, suites, 5.0))
    assert (result.status, result.version, result.suite) == ("supported", "TLSv1.2", 0x009D)
    assert len(result.certificates) == 1
    assert x509.load_der_x509_certificate(result.certificates[0]).subject.rfc4514_string() == "CN=127.0.0.1"


def test_a_server_that_would_choose_ecdhe_is_not_called_rsa_only(server_identity):
    """The raw ClientHello offers what OpenSSL's list adds, in OpenSSL's order, so the server
    chooses as it would for such a client. One that picks ECDHE there is not an RSA-only
    server, and the raw answer is not used for it."""
    context = _server_context(server_identity, "ECDHE-RSA-AES256-SHA:AES256-SHA")
    suites = list(profile.tls12_fallback_suites())
    flight = against(context, lambda port: tls_probe.probe_tls12_flight("127.0.0.1", port, suites, 5.0))
    assert profile.tls12_fallback_suites()[flight.suite] == "ECDHE-RSA-AES256-SHA"
    finding = against(context, _scan)
    assert finding.negotiated_group != "rsa_kx"


def test_an_rsa_server_below_tls_1_2_is_still_obsolete(server_identity):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_1
    context.maximum_version = ssl.TLSVersion.TLSv1_1
    context.set_ciphers("AES256-SHA:@SECLEVEL=0")
    context.load_cert_chain(*server_identity)
    finding = against(context, _scan)
    assert finding.tls_version is None and finding.obsolete_tls_only is True
    assert finding.readiness_band == 0


def test_the_fallback_table_names_each_suite_as_openssl_does():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.set_ciphers("ALL:@SECLEVEL=0")
    by_code = {cipher["id"] & 0xFFFF: cipher["name"] for cipher in context.get_ciphers()}
    table = profile.tls12_fallback_suites()
    assert len(table) == 13
    for code, name in table.items():
        assert by_code[code] == name, hex(code)
    # None of them is on Python's own default list: that list is why the table exists.
    pythons = "ECDH+AESGCM:ECDH+CHACHA20:ECDH+AES:DHE+AES:!aNULL:!eNULL:!aDSS:!SHA1:!AESCCM"
    narrow = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    narrow.set_ciphers(pythons)
    assert not {cipher["name"] for cipher in narrow.get_ciphers()} & set(table.values())


def _certificate_message(*certificates: bytes) -> bytes:
    entries = b"".join(len(item).to_bytes(3, "big") + item for item in certificates)
    return len(entries).to_bytes(3, "big") + entries


def test_the_certificate_message_is_split_into_its_certificates():
    assert tls_probe._certificate_chain(_certificate_message(b"leaf", b"issuer")) == (b"leaf", b"issuer")
    assert tls_probe._certificate_chain(_certificate_message()) == ()


@pytest.mark.parametrize("body", [
    b"", b"\x00\x00",
    (10).to_bytes(3, "big") + b"short",                       # the list is longer than the message
    (5).to_bytes(3, "big") + (9).to_bytes(3, "big") + b"ab",  # a certificate longer than the list
    (3).to_bytes(3, "big") + (0).to_bytes(3, "big"),          # an empty certificate
    (2).to_bytes(3, "big") + b"\x00\x00",                     # half a length
])
def test_a_broken_certificate_message_is_an_error_not_a_shorter_chain(body):
    with pytest.raises(ValueError):
        tls_probe._certificate_chain(body)


def test_a_dh_prime_the_tls_library_refuses_is_still_measured(server_identity):
    """A 1024-bit prime is refused by the strict handshake, so the server is reached by the
    permissive retry. The key exchange used to show as unknown there."""
    context = _server_context(server_identity, "DHE-RSA-AES256-GCM-SHA384", "dh1024.pem")
    finding = against(context, _scan)
    assert "weak_dh_parameters" in finding.validation_failures
    assert finding.negotiated_group == "dhe-1024"
    assert finding.readiness_band == 0 and finding.confidentiality_score == 100


# --------------------------------------------------------------------------------------
# The handshake answered and the probe that reads the key exchange did not
# --------------------------------------------------------------------------------------

def _silent(reason: str):
    async def probe(*args, **kwargs):
        return tls_probe.ProbeResult(None, "not_testable", reason)
    return probe


@pytest.mark.parametrize(("reason", "words"), [
    ("timeout", "the key exchange probe timed out"),
    ("connection:[Errno 104] Connection reset by peer", "the key exchange probe got no answer"),
])
def test_a_group_probe_with_no_answer_is_said_on_the_row(server_identity, monkeypatch, reason, words):
    monkeypatch.setattr(collectors, "probe_negotiated", _silent(reason))
    finding = against(_server_context(server_identity, "ECDHE-RSA-AES256-GCM-SHA384"), _scan)
    # The handshake answered: version and cipher were read.
    assert (finding.tls_version, finding.cipher_suite) == ("TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384")
    assert finding.negotiated_group == "unknown" and finding.not_testable_reason is None
    assert (finding.confidentiality_score, finding.readiness_band, finding.pq_readiness) == (None, None, "unknown")
    assert f"key_exchange (not observed: {words})" in finding.rule_findings
    assert finding.confidentiality_explanation == f"Not measured ({words})."
    assert finding.observations["key_exchange_not_observed"] in ("timed_out", "no_answer")


def test_the_same_server_with_the_probe_answering_has_no_such_line(server_identity, monkeypatch):
    async def answered(*args, **kwargs):
        return tls_probe.ProbeResult("secp256r1", "supported", "server_hello")

    monkeypatch.setattr(collectors, "probe_negotiated", answered)
    finding = against(_server_context(server_identity, "ECDHE-RSA-AES256-GCM-SHA384"), _scan)
    assert finding.negotiated_group != "unknown" and finding.confidentiality_score is not None
    assert "key_exchange_not_observed" not in finding.observations
    assert not any(item.startswith("key_exchange (not observed") for item in finding.rule_findings)


def test_on_a_dhe_server_the_modulus_probe_decides(server_identity, monkeypatch):
    monkeypatch.setattr(collectors, "probe_dhe_modulus", _silent("timeout"))
    finding = against(_server_context(server_identity, "DHE-RSA-AES256-GCM-SHA384", "dh2048.pem"), _scan)
    assert finding.negotiated_group == "unknown"
    assert "key_exchange (not observed: the key exchange probe timed out)" in finding.rule_findings


def test_a_suite_that_names_the_key_exchange_settles_it_whatever_the_probe_heard(server_identity, monkeypatch):
    monkeypatch.setattr(collectors, "probe_negotiated", _silent("timeout"))
    finding = against(_server_context(server_identity, "AES256-GCM-SHA384"), _scan)
    assert finding.negotiated_group == "rsa_kx" and finding.confidentiality_score is not None
    assert "key_exchange_not_observed" not in finding.observations


def test_a_probe_that_was_answered_without_a_group_is_not_a_probe_with_no_answer(server_identity, monkeypatch):
    # The server said something the probe could not read. That is the scanner's gap, not the
    # network's, and must not be excused as not reached.
    monkeypatch.setattr(collectors, "probe_negotiated", _silent("unexpected_record"))
    finding = against(_server_context(server_identity, "ECDHE-RSA-AES256-GCM-SHA384"), _scan)
    assert finding.negotiated_group == "unknown" and finding.confidentiality_score is None
    assert "key_exchange_not_observed" not in finding.observations


@pytest.mark.parametrize(("reason", "expected"), [
    ("timeout", "timed_out"), ("connection:refused", "no_answer"), ("unexpected_record", None),
    ("tls12_alert", None), (None, None), ("", None),
])
def test_only_a_probe_that_heard_nothing_counts_as_no_answer(reason, expected):
    assert collectors._no_answer(reason) == expected


# --------------------------------------------------------------------------------------
# A raw hello with no answer learned nothing (static-rsa.badssl.com, live self-test, 16 Dec)
# --------------------------------------------------------------------------------------

@pytest.fixture
def strict_refused(monkeypatch):
    """The strict handshake refused by an RSA-only server on every Python build. Some builds
    offer no RSA key transport suite and are refused; others are not. Offering ECDHE only
    makes every build take the path where the raw hello decides."""
    real = collectors.ssl.create_default_context

    def without_rsa(*args, **kwargs):
        context = real(*args, **kwargs)
        context.set_ciphers("ECDHE+AESGCM")
        return context

    monkeypatch.setattr(collectors.ssl, "create_default_context", without_rsa)


def _flight(status: str, reason: str):
    async def probe(*args, **kwargs):
        return tls_probe.FlightResult(status, reason)
    return probe


def _rsa_case():
    from pqc_scan.selftest import load_cases

    return next(c for c in load_cases("asd_ism") if c["name"] == "RSA-only host gets the same answer on every Python build")


def test_the_raw_hello_reads_an_rsa_only_server_as_it_is(server_identity, strict_refused):
    finding = against(_server_context(server_identity, "AES256-GCM-SHA384"), _scan)
    assert (finding.tls_version, finding.negotiated_group, finding.obsolete_tls_only) == ("TLSv1.2", "rsa_kx", False)
    assert finding.readiness_band == 1
    assert any(item.startswith("tls_version_not_approved") for item in finding.rule_findings)
    assert any(item.startswith("key_exchange_not_approved") for item in finding.rule_findings)


@pytest.mark.parametrize(("reason", "not_reached"), [
    ("timeout", "timeout"),
    ("connection:[Errno 104] Connection reset by peer", "connection_reset"),
])
def test_a_raw_hello_with_no_answer_leaves_the_row_not_reached(server_identity, strict_refused, monkeypatch, reason, not_reached):
    """The defect: the permissive fallback was asked next, reached TLS 1.2 and called the
    server "obsolete TLS only": band 0, no TLS version finding, no key exchange finding."""
    from pqc_scan.selftest import UNREACHABLE, check

    monkeypatch.setattr(collectors, "probe_tls12_flight", _flight("not_testable", reason))
    finding = against(_server_context(server_identity, "AES256-GCM-SHA384"), _scan)
    assert finding.not_testable_reason == not_reached
    assert (finding.obsolete_tls_only, finding.max_supported_tls, finding.tls_version) == (False, None, None)
    assert (finding.readiness_band, finding.confidentiality_score) == (None, None)
    assert check(_rsa_case(), finding).status == UNREACHABLE


@pytest.mark.parametrize("answer", [
    ("not_supported", "tls12_alert"),
    ("not_testable", "tls12_suite_not_offered"),
    ("not_testable", "0 bytes read on a total of 5 expected bytes"),
])
def test_a_raw_hello_that_was_answered_lets_the_ladder_carry_on_as_before(server_identity, strict_refused, monkeypatch, answer):
    # The server said something, or closed the connection itself: the next step is asked,
    # as it always was. Only silence stops the ladder.
    monkeypatch.setattr(collectors, "probe_tls12_flight", _flight(*answer))
    finding = against(_server_context(server_identity, "AES256-GCM-SHA384"), _scan)
    assert finding.obsolete_tls_only and finding.max_supported_tls == "TLSv1.2"
    assert finding.not_testable_reason is None
