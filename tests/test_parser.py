import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pqc_scan import profile
from pqc_scan.parsers import RuleEngine, parse_certificate_pem


@pytest.fixture
def dummy_engine():
    return RuleEngine("asd_ism")

def test_signature_patterns(dummy_engine):
    # ISM approved asymmetric algorithms and ML-DSA parameter guidance, September 2026 PDF pp. 4, 10.
    assert dummy_engine.classify_signature("ml-dsa-87") == "APPROVED"
    assert dummy_engine.classify_signature("ml-dsa-65") == "TRANSITIONAL"
    assert dummy_engine.classify_signature("mldsa44") == "NOT_APPROVED"
    assert dummy_engine.classify_signature("SLH-DSA-SHA2-128s") == "NOT_APPROVED"
    assert dummy_engine.classify_signature("ecdsa-with-SHA384") == "NOT_APPROVED_AFTER_2030"
    assert dummy_engine.classify_signature("sha256WithRSAEncryption") == "NOT_APPROVED_AFTER_2030"
    assert dummy_engine.classify_signature("rsassaPss") == "NOT_APPROVED_AFTER_2030"
    assert dummy_engine.classify_signature("ed25519") == "NOT_APPROVED"
    assert dummy_engine.classify_signature("dsa_with_SHA256") == "NOT_APPROVED"
    assert dummy_engine.classify_signature("MLKEM1024") == "APPROVED"
    assert dummy_engine.classify_signature("MLKEM512") == "NOT_APPROVED"

def test_group_aliases(dummy_engine):
    assert dummy_engine.classify_key_exchange("x25519") == "NOT_APPROVED_AFTER_2030"
    assert dummy_engine.classify_key_exchange("curve25519") == "NOT_APPROVED_AFTER_2030"
    assert dummy_engine.classify_key_exchange("secp256r1") == "NOT_APPROVED_AFTER_2030"
    assert dummy_engine.classify_key_exchange("p-521") == "NOT_APPROVED_AFTER_2030"


def test_rules_load_from_any_working_directory(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    engine = RuleEngine("asd_ism")

    assert engine.profile_name == "asd_ism"
    assert profile.common()["group_aliases"]["p-521"] == "p-521"


def test_parse_certificate_pem_returns_certificate_data(dummy_engine):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.test")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.test")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")

    parsed = parse_certificate_pem(pem, dummy_engine)

    assert parsed.fingerprint_sha256 == certificate.fingerprint(hashes.SHA256()).hex()
    assert parsed.subject_cn == "example.test"
    assert parsed.sans == ["example.test"]
    assert parsed.pub_key_algo == "RSA"
    assert parsed.pub_key_size == 2048
    assert parsed.sig_hash == "sha256"
    assert parsed.is_self_signed is True
    assert parsed.is_ca is True
    assert parsed.pub_key_classification == "NOT_APPROVED_AFTER_2030"

def test_ssh_algorithms_are_classified_from_the_profile(dummy_engine):

    # key exchange: ML-KEM hybrid is transitional, classical retires in 2030, SHA-1 is out
    assert dummy_engine.classify_ssh("key_exchange", "mlkem768x25519-sha256") == "TRANSITIONAL"
    assert dummy_engine.classify_ssh("key_exchange", "curve25519-sha256") == "NOT_APPROVED_AFTER_2030"
    assert dummy_engine.classify_ssh("key_exchange", "diffie-hellman-group14-sha1") == "NOT_APPROVED"
    # sntrup761 is NTRU Prime, not ML-KEM, so it is not an ASD-approved post-quantum algorithm
    assert dummy_engine.classify_ssh("key_exchange", "sntrup761x25519-sha512") == "NOT_APPROVED_AFTER_2030"

    # host keys: ssh-rsa is SHA-1 signed, ssh-dss is DSA, neither is approved
    assert dummy_engine.classify_ssh("host_keys", "ssh-rsa") == "NOT_APPROVED"
    assert dummy_engine.classify_ssh("host_keys", "ssh-dss") == "NOT_APPROVED"
    assert dummy_engine.classify_ssh("host_keys", "rsa-sha2-512") == "NOT_APPROVED_AFTER_2030"
    # certificate host key types inherit their base algorithm
    assert dummy_engine.classify_ssh("host_keys", "ssh-rsa-cert-v01@openssh.com") == "NOT_APPROVED"

    # AES is the only approved symmetric algorithm, so ChaCha20 is not approved
    assert dummy_engine.classify_ssh("ciphers", "aes256-gcm@openssh.com") == "APPROVED"
    assert dummy_engine.classify_ssh("ciphers", "chacha20-poly1305@openssh.com") == "NOT_APPROVED"
    assert dummy_engine.classify_ssh("ciphers", "aes128-gcm@openssh.com") == "NOT_APPROVED_AFTER_2030"

    # SHA-256 is not approved beyond 2030; SHA-512 is
    assert dummy_engine.classify_ssh("macs", "hmac-sha2-512-etm@openssh.com") == "APPROVED"
    assert dummy_engine.classify_ssh("macs", "hmac-sha2-256-etm@openssh.com") == "NOT_APPROVED_AFTER_2030"
    assert dummy_engine.classify_ssh("macs", "hmac-sha1") == "NOT_APPROVED"

    # signalling entries are not algorithms and must not appear as findings
    assert dummy_engine.ssh_ignored("ext-info-s")
    assert dummy_engine.ssh_ignored("kex-strict-s-v00@openssh.com")
    assert not dummy_engine.ssh_ignored("curve25519-sha256")


# --------------------------------------------------------------------------------------
# ML-DSA certificate keys are named and classified by parameter set
# --------------------------------------------------------------------------------------

def _golden_certificate(name: str, engine):
    from pathlib import Path

    text = (Path(__file__).resolve().parent / "golden" / "certs" / f"{name}.pem").read_text(encoding="ascii")
    end = "-----END CERTIFICATE-----"
    return parse_certificate_pem(text.split(end)[0] + end, engine)


@pytest.mark.parametrize(("fixture", "algorithm", "classification"), [
    ("mldsa87-chain", "ML-DSA-87", "APPROVED"),
    ("mldsa65-chain", "ML-DSA-65", "TRANSITIONAL"),
])
def test_a_real_ml_dsa_certificate_key_is_named_by_its_parameter_set(dummy_engine, fixture, algorithm, classification):
    """It used to come out as the library's class name, MLDSA87PublicKey, which no profile
    lists, so the key of a real post-quantum certificate was reported as unclassified."""
    certificate = _golden_certificate(fixture, dummy_engine)
    assert certificate.pub_key_algo == algorithm
    assert certificate.pub_key_classification == classification
    # The key and the signature now agree, as they should for one algorithm.
    assert certificate.sig_classification == classification


def test_an_ml_dsa_44_key_is_not_approved(dummy_engine):
    assert dummy_engine.classify_public_key("ML-DSA-44") == "NOT_APPROVED"


def test_an_unlisted_parameter_set_falls_back_to_its_family_not_to_a_pass(dummy_engine):
    assert dummy_engine.classify_public_key("ML-DSA-99") == "REVIEW"
    assert dummy_engine.classify_public_key("ML-DSA") == "REVIEW"
    # A family is matched on a whole name: RSA does not swallow RSASSA, DH does not swallow DHX.
    assert dummy_engine.classify_public_key("RSAX") == "REVIEW"
    assert dummy_engine.classify_public_key("rsa") == "NOT_APPROVED_AFTER_2030"


def test_a_post_quantum_certificate_is_not_counted_as_classical(dummy_engine, monkeypatch):
    import io

    from rich.console import Console

    from pqc_scan import reporters
    from pqc_scan.models import HostFinding, Target

    certificate = _golden_certificate("mldsa87-chain", dummy_engine)
    findings = [
        HostFinding(target=Target(hostname=f"h{index}.example"), certificate_fingerprints=[certificate.fingerprint_sha256])
        for index in range(2)
    ]
    buffer = io.StringIO()
    monkeypatch.setattr(reporters, "Console", lambda *a, **k: Console(file=buffer, width=160, no_color=True))
    reporters.Reporter(
        findings, {certificate.fingerprint_sha256: certificate}, "asd_ism", wide=True, engine=dummy_engine,
    ).write_terminal()
    assert "Classical certs   0 of 2" in buffer.getvalue()


@pytest.mark.parametrize(("call", "argument"), [
    ("classify_key_exchange", "made-up-group"),
    ("classify_signature", "made-up-signature"),
    ("classify_public_key", "MadeUpKey"),
])
def test_the_warning_for_an_unknown_algorithm_names_the_algorithm(dummy_engine, caplog, call, argument):
    """Three log lines printed the literal text {algorithm} where the name belonged."""
    import logging

    with caplog.at_level(logging.WARNING, logger="pqc_scan.parsers"):
        assert getattr(dummy_engine, call)(argument) == "REVIEW"
    assert argument in caplog.text and "{" not in caplog.text
    assert "Classified as REVIEW" in caplog.text


# --------------------------------------------------------------------------------------
# AES-GCM means AES and GCM
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("suite", "is_aes_gcm"), [
    ("tls_aes_256_gcm_sha384", True),
    ("tls_aes_128_gcm_sha256", True),
    ("ecdhe-rsa-aes256-gcm-sha384", True),
    ("ecdhe-ecdsa-aes128-gcm-sha256", True),
    ("dhe-rsa-aes256-gcm-sha384", True),
    ("aes256-gcm-sha384", True),
    ("tls_ecdhe_rsa_with_aes_256_gcm_sha384", True),
    # GCM, and not AES. These passed while the check asked only for "gcm".
    ("ecdhe-aria256-gcm-sha384", False),
    ("ecdhe-ecdsa-aria128-gcm-sha256", False),
    ("tls_rsa_with_camellia_256_gcm_sha384", False),
    ("tls_ecdhe_rsa_with_camellia_128_gcm_sha256", False),
    ("tls_ecdhe_rsa_with_aria_256_gcm_sha384", False),
    # AES, and not GCM.
    ("ecdhe-rsa-aes256-sha384", False),
    ("ecdhe-ecdsa-aes256-ccm", False),
    ("tls_chacha20_poly1305_sha256", False),
])
def test_only_aes_with_gcm_is_in_the_aes_gcm_family_for_tls(dummy_engine, suite, is_aes_gcm):
    assert dummy_engine.in_required_family("tls", suite) is is_aes_gcm


@pytest.mark.parametrize(("transform", "is_aes_gcm"), [
    ("ENCR_AES_GCM_16", True), ("ENCR_AES_GCM_12", True), ("ENCR_AES_GCM_8", True),
    ("ENCR_AES_CBC", False), ("ENCR_AES_CCM_16", False), ("ENCR_CHACHA20_POLY1305", False),
    ("ENCR_CAMELLIA_CBC", False), ("ENCR_3DES", False),
])
def test_only_aes_with_gcm_is_in_the_aes_gcm_family_for_ipsec(dummy_engine, transform, is_aes_gcm):
    assert dummy_engine.in_required_family("ipsec", transform) is is_aes_gcm


@pytest.mark.parametrize("suite", ["ECDHE-ARIA256-GCM-SHA384", "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384"])
def test_a_gcm_suite_that_is_not_aes_is_reported_as_not_aes_gcm(dummy_engine, suite):
    from pqc_scan.models import HostFinding, Target
    from pqc_scan.scoring import Scorer

    finding = HostFinding(
        target=Target(hostname="x.example"), service="tls", tls_version="TLSv1.2",
        cipher_suite=suite, negotiated_group="secp384r1", pq_status="not_supported",
    )
    scorer = Scorer(dummy_engine)
    scorer.calculate_scores(finding, {}, dummy_engine)
    scorer.assign_readiness_band(finding)
    assert "cipher_not_aes_gcm (ISM-1369)" in finding.rule_findings
    assert finding.readiness_band == 1


# --------------------------------------------------------------------------------------
# ARIA and CAMELLIA are not approved symmetric algorithms under the ISM
# --------------------------------------------------------------------------------------

def _symmetric_findings(engine, suite: str, version: str = "TLSv1.2") -> list[str]:
    from pqc_scan.models import HostFinding, Target
    from pqc_scan.scoring import Scorer

    finding = HostFinding(
        target=Target(hostname="x.example"), service="tls", tls_version=version,
        cipher_suite=suite, negotiated_group="secp384r1", pq_status="not_supported",
    )
    Scorer(engine).calculate_scores(finding, {}, engine)
    return [item for item in finding.rule_findings if item.startswith("symmetric")]


@pytest.mark.parametrize("suite", [
    "ECDHE-ARIA256-GCM-SHA384", "ECDHE-ECDSA-ARIA128-GCM-SHA256", "ARIA256-GCM-SHA384",
    "ECDHE-RSA-CAMELLIA256-SHA384", "CAMELLIA128-SHA", "DHE-RSA-CAMELLIA256-SHA",
    "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
])
def test_aria_and_camellia_are_reported_as_not_approved(dummy_engine, suite):
    """The ISM approves AES only. Neither cipher was in the table, and a cipher the table
    does not name raises no finding, so these endpoints were reported like AES ones."""
    assert _symmetric_findings(dummy_engine, suite) == ["symmetric_not_approved"]


@pytest.mark.parametrize(("suite", "version", "expected"), [
    ("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", []),
    ("TLS_AES_256_GCM_SHA384", "TLSv1.3", []),
    ("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", ["symmetric_not_approved_after_2030"]),
    ("TLS_AES_128_GCM_SHA256", "TLSv1.3", ["symmetric_not_approved_after_2030"]),
    ("ECDHE-RSA-CHACHA20-POLY1305", "TLSv1.2", ["symmetric_not_approved"]),
])
def test_the_new_words_change_nothing_for_other_ciphers(dummy_engine, suite, version, expected):
    assert _symmetric_findings(dummy_engine, suite, version) == expected


def test_the_new_words_catch_only_aria_and_camellia_among_every_suite_openssl_knows(dummy_engine):
    import ssl

    from pqc_scan.scoring import cipher_match_name

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    caught = 0
    for cipher in context.get_ciphers():
        name = cipher_match_name(cipher["name"])
        # OpenSSL's own description names the cipher: "Enc=ARIAGCM(256)", "Enc=Camellia(128)".
        encryption = cipher["description"].split("Enc=")[1].split("(")[0].upper()
        is_one = encryption.startswith(("ARIA", "CAMELLIA"))
        assert (("aria" in name) or ("camellia" in name)) is is_one, cipher["name"]
        caught += is_one
    assert caught > 20
