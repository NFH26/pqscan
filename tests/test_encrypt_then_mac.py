"""Encrypt-then-MAC (RFC 7366) on a CBC suite below TLS 1.3.

Python's ssl module does not say whether the extension was agreed, so the probe asks in a
ClientHello of its own and reads the server's hello. The servers here are real TLS servers on
127.0.0.1: the bytes read are the bytes OpenSSL sends. Nothing leaves the machine.
"""
import datetime
import shutil
import ssl
import struct

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from local_tls import against

from pqc_scan import profile, tls_probe
from pqc_scan.collectors import _suite_code
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.scoring import Scorer

CBC_SUITE = "ECDHE-RSA-AES128-SHA256"          # TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
NO_ENCRYPT_THEN_MAC = 0x00080000               # SSL_OP_NO_ENCRYPT_THEN_MAC; ssl has no name for it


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
    folder = tmp_path_factory.mktemp("etm")
    (folder / "cert.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    return str(folder / "cert.pem"), str(folder / "key.pem")


def _server(identity: tuple[str, str], ciphers: str = CBC_SUITE, takes_it: bool = True) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(f"{ciphers}:@SECLEVEL=0")
    context.load_cert_chain(*identity)
    if not takes_it:
        context.options |= NO_ENCRYPT_THEN_MAC
    return context


@pytest.fixture
def rules_copy(tmp_path, monkeypatch):
    target = tmp_path / "rules"
    shutil.copytree(profile.RULES_DIR, target, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(profile, "RULES_DIR", target)
    profile.common.cache_clear()
    yield target
    profile.common.cache_clear()


@pytest.fixture
def rule_on(rules_copy):
    """The ISM with the encrypt-then-MAC check switched on and a weight for its finding."""
    for name, old, new in (
        ("asd_ism.yaml", '  "tls.encrypt_then_mac": "not_in_standard"\n', '  "tls.encrypt_then_mac": "on"\n'),
        ("scoring.yaml", '    "cipher_not_aes_gcm": 20\n', '    "cipher_not_aes_gcm": 20\n    "cbc_without_encrypt_then_mac": 25\n'
                         '    "accepted_cbc_without_encrypt_then_mac": 25\n'),
    ):
        path = rules_copy / name
        text = path.read_text(encoding="utf-8")
        assert text.count(old) == 1
        path.write_text(text.replace(old, new), encoding="utf-8")
    return RuleEngine("asd_ism")


# --------------------------------------------------------------------------------------
# The wire
# --------------------------------------------------------------------------------------

def _server_hello(extensions: bytes | None, suite: int = 0xC027) -> bytes:
    body = struct.pack(">H", 0x0303) + bytes(32) + bytes([0]) + struct.pack(">H", suite) + bytes([0])
    if extensions is not None:
        body += struct.pack(">H", len(extensions)) + extensions
    return bytes([2]) + len(body).to_bytes(3, "big") + body


def test_the_hello_offers_the_extension_only_when_asked():
    asked = tls_probe._client_hello("x.example", [0x0017], tls13=False, suites=[0xC027], encrypt_then_mac=True)
    plain = tls_probe._client_hello("x.example", [0x0017], tls13=False, suites=[0xC027])
    marker = struct.pack(">HH", tls_probe.ENCRYPT_THEN_MAC, 0)
    assert asked.endswith(marker) and len(asked) == len(plain) + 4


def test_the_extensions_of_a_server_hello_are_read():
    renegotiation = struct.pack(">HHB", 0xFF01, 1, 0)
    taken = struct.pack(">HH", 22, 0)
    assert tls_probe._server_hello_extensions(_server_hello(renegotiation + taken)) == {0xFF01, 22}
    assert tls_probe._server_hello_extensions(_server_hello(renegotiation)) == {0xFF01}
    assert tls_probe._server_hello_extensions(_server_hello(b"")) == set()
    assert tls_probe._server_hello_extensions(_server_hello(None)) == set()


@pytest.mark.parametrize("broken", [
    _server_hello(struct.pack(">HH", 22, 0))[:-2],             # the block is shorter than it says
    _server_hello(struct.pack(">HH", 22, 5)),                  # an extension longer than the block
    _server_hello(None) + b"\x00",                             # one stray byte where a length belongs
])
def test_a_server_hello_that_does_not_add_up_is_an_error_not_an_answer(broken):
    fixed = bytes([2]) + (len(broken) - 4).to_bytes(3, "big") + broken[4:]
    with pytest.raises(ValueError, match="truncated_server_hello"):
        tls_probe._server_hello_extensions(fixed)


def test_a_real_server_that_takes_the_extension_says_so(server_identity):
    code = _suite_code(CBC_SUITE)
    assert code == 0xC027
    result = against(_server(server_identity), lambda port: tls_probe.probe_encrypt_then_mac("127.0.0.1", port, code))
    assert (result.accepted, result.status) == (True, "supported")


def test_a_real_server_that_refuses_the_extension_says_so(server_identity):
    result = against(
        _server(server_identity, takes_it=False),
        lambda port: tls_probe.probe_encrypt_then_mac("127.0.0.1", port, _suite_code(CBC_SUITE)),
    )
    assert (result.accepted, result.status) == (False, "not_supported")


def test_a_server_without_the_suite_gives_no_answer(server_identity):
    result = against(
        _server(server_identity, ciphers="ECDHE-RSA-AES256-GCM-SHA384"),
        lambda port: tls_probe.probe_encrypt_then_mac("127.0.0.1", port, _suite_code(CBC_SUITE)),
    )
    assert result.accepted is None and result.status == "not_testable"


def test_nothing_listening_gives_no_answer():
    import asyncio

    result = asyncio.run(tls_probe.probe_encrypt_then_mac("127.0.0.1", 1, 0xC027, timeout=2.0))
    assert result.accepted is None


# --------------------------------------------------------------------------------------
# From the probe to the finding
# --------------------------------------------------------------------------------------

def _scan(engine, port: int):
    async def go():
        context = ProbeContext(engine=engine, timeout=5.0)
        finding = await run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls"), context)
        scorer = Scorer(engine)
        scorer.calculate_scores(finding, context.certificates, engine)
        scorer.assign_readiness_band(finding)
        return finding

    return go()


def _named(finding, key: str) -> list[str]:
    return [item for item in finding.rule_findings if item.startswith(key)]


def test_a_cbc_server_without_encrypt_then_mac_is_a_finding(rule_on, server_identity):
    finding = against(_server(server_identity, takes_it=False), lambda port: _scan(rule_on, port))
    assert finding.cipher_suite == CBC_SUITE and finding.observations["encrypt_then_mac"] is False
    assert _named(finding, "cbc_without_encrypt_then_mac") == ["cbc_without_encrypt_then_mac"]


def test_a_cbc_server_with_encrypt_then_mac_is_clean_on_this_point(rule_on, server_identity):
    finding = against(_server(server_identity), lambda port: _scan(rule_on, port))
    assert finding.cipher_suite == CBC_SUITE and finding.observations["encrypt_then_mac"] is True
    assert _named(finding, "cbc_without_encrypt_then_mac") == [] and _named(finding, "encrypt_then_mac") == []


def test_a_suite_that_is_not_cbc_is_not_asked_about(rule_on, server_identity):
    finding = against(_server(server_identity, ciphers="ECDHE-RSA-AES256-GCM-SHA384"), lambda port: _scan(rule_on, port))
    assert "encrypt_then_mac" not in finding.observations
    assert _named(finding, "cbc_without_encrypt_then_mac") == [] and _named(finding, "encrypt_then_mac") == []


def test_a_profile_without_the_rule_asks_nothing_and_reports_nothing(server_identity, monkeypatch):
    asked = []

    async def spy(*args, **kwargs):
        asked.append(args)
        return tls_probe.ExtensionResult(False, "not_supported")

    monkeypatch.setattr("pqc_scan.collectors.probe_encrypt_then_mac", spy)
    finding = against(_server(server_identity, takes_it=False), lambda port: _scan(RuleEngine("asd_ism"), port))
    assert finding.cipher_suite == CBC_SUITE
    assert asked == [] and "encrypt_then_mac" not in finding.observations
    assert not any("encrypt_then_mac" in item for item in finding.rule_findings)


def test_no_answer_is_reported_as_not_observed_and_costs_nothing(rule_on):
    def scored(**observations):
        finding = HostFinding(
            target=Target(hostname="x.example"), service="tls", tls_version="TLSv1.2", cipher_suite=CBC_SUITE,
            negotiated_group="secp384r1", pq_status="not_supported", observations=observations,
        )
        scorer = Scorer(rule_on)
        scorer.calculate_scores(finding, {}, rule_on)
        scorer.assign_readiness_band(finding)
        return finding

    taken, unknown, missing = scored(encrypt_then_mac=True), scored(encrypt_then_mac=None), scored()
    refused = scored(encrypt_then_mac=False)
    assert "cbc_without_encrypt_then_mac (+25)" in refused.confidentiality_explanation
    assert "cbc_without_encrypt_then_mac" not in taken.confidentiality_explanation
    for finding in (unknown, missing):
        assert _named(finding, "encrypt_then_mac") == ["encrypt_then_mac (not observed: the server did not answer the question)"]
        assert _named(finding, "cbc_without_encrypt_then_mac") == []
        assert (finding.confidentiality_score, finding.readiness_band) == (taken.confidentiality_score, taken.readiness_band)
    # TLS 1.3 has no CBC suite and no such question.
    tls13 = HostFinding(target=Target(hostname="x.example"), service="tls", tls_version="TLSv1.3",
                        cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1", pq_status="not_supported")
    Scorer(rule_on).calculate_scores(tls13, {}, rule_on)
    assert not any("encrypt_then_mac" in item for item in tls13.rule_findings)


def test_the_check_needs_its_weight(rules_copy):
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace('"tls.encrypt_then_mac": "not_in_standard"', '"tls.encrypt_then_mac": "on"'), encoding="utf-8")
    with pytest.raises(profile.ProfileError, match="cbc_without_encrypt_then_mac"):
        RuleEngine("asd_ism")
