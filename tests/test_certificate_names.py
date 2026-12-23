"""Names for algorithms the cryptography library does not name (R12, R13, R21).

Certificates here are built by hand: a real ECDSA certificate is made, and the OIDs of its
signature or key are swapped in the DER. The signature no longer verifies, which does not
matter: PQScan reads certificates, it does not verify them here.
"""
from __future__ import annotations

import base64
import datetime
import random
import struct

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pqc_scan import ike_probe, parsers
from pqc_scan import profile as rule_files
from pqc_scan.models import CertificateData, HostFinding, Target
from pqc_scan.parsers import RuleEngine, parse_certificate_pem
from pqc_scan.scoring import Scorer

ECDSA_WITH_SHA384 = "1.2.840.10045.4.3.3"
EC_PUBLIC_KEY = "1.2.840.10045.2.1"

# From the published RFCs, read on 2026-12-21. The table in common.yaml must say the same.
RFC_9909_SLH_DSA = {
    20: "SLH-DSA-SHA2-128s", 21: "SLH-DSA-SHA2-128f", 22: "SLH-DSA-SHA2-192s", 23: "SLH-DSA-SHA2-192f",
    24: "SLH-DSA-SHA2-256s", 25: "SLH-DSA-SHA2-256f", 26: "SLH-DSA-SHAKE-128s", 27: "SLH-DSA-SHAKE-128f",
    28: "SLH-DSA-SHAKE-192s", 29: "SLH-DSA-SHAKE-192f", 30: "SLH-DSA-SHAKE-256s", 31: "SLH-DSA-SHAKE-256f",
}
RFC_10073_COMPOSITE = {
    37: "MLDSA44-RSA2048-PSS-SHA256", 38: "MLDSA44-RSA2048-PKCS15-SHA256", 39: "MLDSA44-Ed25519-SHA512",
    40: "MLDSA44-ECDSA-P256-SHA256", 41: "MLDSA65-RSA3072-PSS-SHA512", 42: "MLDSA65-RSA3072-PKCS15-SHA512",
    43: "MLDSA65-RSA4096-PSS-SHA512", 44: "MLDSA65-RSA4096-PKCS15-SHA512", 45: "MLDSA65-ECDSA-P256-SHA512",
    46: "MLDSA65-ECDSA-P384-SHA512", 47: "MLDSA65-ECDSA-brainpoolP256r1-SHA512", 48: "MLDSA65-Ed25519-SHA512",
    49: "MLDSA87-ECDSA-P384-SHA512", 50: "MLDSA87-ECDSA-brainpoolP384r1-SHA512", 51: "MLDSA87-Ed448-SHAKE256",
    52: "MLDSA87-RSA3072-PSS-SHA512", 53: "MLDSA87-RSA4096-PSS-SHA512", 54: "MLDSA87-ECDSA-P521-SHA512",
}
RFC_8692_SHAKE = {
    30: ("RSASSA-PSS-SHAKE128", "shake128"), 31: ("RSASSA-PSS-SHAKE256", "shake256"),
    32: ("ecdsa-with-SHAKE128", "shake128"), 33: ("ecdsa-with-SHAKE256", "shake256"),
}
RFC_9881_ML_DSA = {17: "ML-DSA-44", 18: "ML-DSA-65", 19: "ML-DSA-87"}


# A minimal DER reader and writer: enough to swap one OID for another and fix every length.
def _read(data: bytes, position: int) -> tuple[int, bytes, int]:
    tag = data[position]
    length = data[position + 1]
    position += 2
    if length & 0x80:
        size = length & 0x7F
        length = int.from_bytes(data[position:position + size], "big")
        position += size
    return tag, data[position:position + length], position + length


def _tree(data: bytes) -> list:
    nodes, position = [], 0
    while position < len(data):
        tag, value, position = _read(data, position)
        nodes.append((tag, _tree(value) if tag in (0x30, 0x31, 0xA0, 0xA3) else value))
    return nodes


def _length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _write(nodes: list) -> bytes:
    out = b""
    for tag, value in nodes:
        body = _write(value) if isinstance(value, list) else value
        out += bytes([tag]) + _length(len(body)) + body
    return out


def _oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for number in parts[2:]:
        chunk = [number & 0x7F]
        number >>= 7
        while number:
            chunk.append(0x80 | (number & 0x7F))
            number >>= 7
        body += bytes(reversed(chunk))
    return body


def _swap(nodes: list, old: bytes, new: bytes) -> list:
    return [
        (tag, _swap(value, old, new) if isinstance(value, list) else (new if tag == 0x06 and value == old else value))
        for tag, value in nodes
    ]


@pytest.fixture(scope="module")
def ecdsa_der() -> bytes:
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "names.example")])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=30))
        .sign(key, hashes.SHA384())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


def _pem(der: bytes, signature: str | None = None, key: str | None = None) -> str:
    nodes = _tree(der)
    if signature:
        nodes = _swap(nodes, _oid(ECDSA_WITH_SHA384), _oid(signature))
    if key:
        nodes = _swap(nodes, _oid(EC_PUBLIC_KEY), _oid(key))
    certificate = x509.load_der_x509_certificate(_write(nodes))
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


@pytest.fixture(scope="module")
def ncs2() -> RuleEngine:
    return RuleEngine("nca_ncs2")


@pytest.fixture(scope="module")
def ism() -> RuleEngine:
    return RuleEngine("asd_ism")


def test_the_table_says_what_the_rfcs_say() -> None:
    table = rule_files.common()["certificate_algorithms"]
    expected = {f"2.16.840.1.101.3.4.3.{n}": (name, None) for n, name in {**RFC_9881_ML_DSA, **RFC_9909_SLH_DSA}.items()}
    expected |= {f"1.3.6.1.5.5.7.6.{n}": (name, None) for n, name in RFC_10073_COMPOSITE.items()}
    expected |= {f"1.3.6.1.5.5.7.6.{n}": pair for n, pair in RFC_8692_SHAKE.items()}
    assert {oid: rule_files.certificate_algorithm(oid) for oid in table} == expected


def test_the_der_helper_round_trips(ecdsa_der: bytes) -> None:
    assert _write(_tree(ecdsa_der)) == ecdsa_der


@pytest.mark.parametrize("number, name", sorted(RFC_9909_SLH_DSA.items()))
def test_an_slh_dsa_certificate_is_read_and_named(ecdsa_der: bytes, ncs2: RuleEngine, number: int, name: str) -> None:
    oid = f"2.16.840.1.101.3.4.3.{number}"
    certificate = parse_certificate_pem(_pem(ecdsa_der, signature=oid, key=oid), ncs2)
    assert certificate.sig_algo == name
    assert certificate.pub_key_algo == name
    assert certificate.sig_hash is None
    assert certificate.pub_key_size is None and certificate.pub_key_exponent is None
    # NCS2-2-5-2: SLH-DSA alone is not a hybrid, at basic.
    assert certificate.sig_classification == "NOT_PAIRED"
    assert certificate.pub_key_classification == "NOT_PAIRED"


@pytest.mark.parametrize("number, name", sorted(RFC_10073_COMPOSITE.items()))
def test_a_composite_ml_dsa_certificate_is_read_and_named(
    ecdsa_der: bytes, ncs2: RuleEngine, number: int, name: str,
) -> None:
    oid = f"1.3.6.1.5.5.7.6.{number}"
    certificate = parse_certificate_pem(_pem(ecdsa_der, signature=oid, key=oid), ncs2)
    assert certificate.sig_algo == name
    assert certificate.pub_key_algo == name
    # The profile has no pattern for hybrids yet: ML-DSA-44 inside one is not accepted
    # (open point 5), and every other reads REVIEW, never a pass.
    expected = "NOT_ACCEPTED" if name.startswith("MLDSA44") else "REVIEW"
    assert certificate.sig_classification == expected
    # The key is the same hybrid, so it is judged the same.
    assert certificate.pub_key_classification == expected


@pytest.mark.parametrize("level", ["NC", "OS", "P", "S", "TS"])
@pytest.mark.parametrize("name", sorted(RFC_10073_COMPOSITE.values()))
def test_the_ism_judges_a_composite_key_as_its_signature(level: str, name: str) -> None:
    """ISM-1996 through either half, with the limits of the level on RSA and ECDSA."""
    engine = RuleEngine("asd_ism").at(level)
    judged = engine.classify_public_key(name)
    assert judged == engine.classify_signature(name) != engine.unknown_class
    if not name.startswith("MLDSA44"):
        assert judged == "TRANSITIONAL"
    if name == "MLDSA44-RSA2048-PSS-SHA256":
        assert judged == ("NOT_APPROVED" if level in ("S", "TS") else "NOT_APPROVED_AFTER_2030")


def test_only_a_composite_name_borrows_the_signature_patterns() -> None:
    engine = RuleEngine("asd_ism")
    for name in ("MLDSA87", "MLDSA99-RSA2048-PSS-SHA256", "RSASSA-PSS-SHAKE128"):
        assert engine.classify_public_key(name) == engine.unknown_class, name


def test_a_composite_root_key_below_ml_dsa_87_is_barred(ncs2: RuleEngine) -> None:
    # NCS2-5-1-3-1: a root uses PQC of the advanced level only.
    barred = {name for name in ncs2.rules["certificates"]["root"]["not_accepted_key_types"] if name.startswith("MLDSA")}
    assert barred == {name for name in RFC_10073_COMPOSITE.values() if not name.startswith("MLDSA87")}


@pytest.mark.parametrize("number", sorted(RFC_8692_SHAKE))
def test_a_shake_signature_is_named_with_its_hash(ecdsa_der: bytes, ncs2: RuleEngine, number: int) -> None:
    name, digest = RFC_8692_SHAKE[number]
    certificate = parse_certificate_pem(_pem(ecdsa_der, signature=f"1.3.6.1.5.5.7.6.{number}"), ncs2)
    assert (certificate.sig_algo, certificate.sig_hash) == (name, digest)
    assert certificate.pub_key_algo == "ECDSA" and certificate.pub_key_curve == "secp384r1"


@pytest.mark.parametrize("number, name", sorted(RFC_9881_ML_DSA.items()))
def test_ml_dsa_signatures_keep_the_libraries_name(ecdsa_der: bytes, ncs2: RuleEngine, number: int, name: str) -> None:
    certificate = parse_certificate_pem(_pem(ecdsa_der, signature=f"2.16.840.1.101.3.4.3.{number}"), ncs2)
    assert certificate.sig_algo == name


def test_an_oid_nobody_names_is_its_number_and_the_certificate_is_kept(ecdsa_der: bytes, ncs2: RuleEngine) -> None:
    oid = "1.3.6.1.4.1.99999.1.2"
    certificate = parse_certificate_pem(_pem(ecdsa_der, signature=oid, key=oid), ncs2)
    assert certificate.sig_algo == oid
    assert certificate.pub_key_algo == oid
    assert "Unknown OID" not in (certificate.sig_algo, certificate.pub_key_algo)
    assert certificate.sig_classification == "REVIEW"
    assert certificate.pub_key_classification == "REVIEW"


def test_an_ordinary_certificate_is_read_as_before(ecdsa_der: bytes, ncs2: RuleEngine) -> None:
    certificate = parse_certificate_pem(_pem(ecdsa_der), ncs2)
    assert (certificate.sig_algo, certificate.sig_hash) == ("ecdsa-with-SHA384", "sha384")
    assert (certificate.pub_key_algo, certificate.pub_key_size, certificate.pub_key_curve) == ("ECDSA", 384, "secp384r1")


def test_the_ncs2_advanced_level_judges_a_composite_by_its_ml_dsa_half(ncs2: RuleEngine) -> None:
    advanced = ncs2.for_target(Target(hostname="x", port=443, classification="advanced"))
    assert advanced.classify_signature("MLDSA65-ECDSA-P384-SHA512") == "NOT_ACCEPTED"
    assert advanced.classify_signature("MLDSA87-ECDSA-P384-SHA512") == "REVIEW"


class _KeyRaises:
    """A real certificate whose key the library refuses with the given error."""

    def __init__(self, certificate: x509.Certificate, error: Exception) -> None:
        self._certificate, self._error = certificate, error

    def public_key(self) -> object:
        raise self._error

    def __getattr__(self, name: str) -> object:
        return getattr(self._certificate, name)


def test_an_older_library_says_unknown_key_type_with_a_value_error(
    ecdsa_der: bytes, ncs2: RuleEngine, monkeypatch: pytest.MonkeyPatch,
) -> None:
    oid = "2.16.840.1.101.3.4.3.24"
    pem = _pem(ecdsa_der, signature=oid, key=oid)
    real = x509.load_pem_x509_certificate(pem.encode("ascii"))
    monkeypatch.setattr(parsers.x509, "load_pem_x509_certificate",
                        lambda data: _KeyRaises(real, ValueError(f"Unknown key type: {oid}")))
    assert parse_certificate_pem(pem, ncs2).pub_key_algo == "SLH-DSA-SHA2-256s"
    # A broken key of a known type is still an error, not a certificate with a named key.
    monkeypatch.setattr(parsers.x509, "load_pem_x509_certificate",
                        lambda data: _KeyRaises(real, ValueError("Invalid EC key")))
    with pytest.raises(ValueError, match="Invalid EC key"):
        parse_certificate_pem(pem, ncs2)


def test_the_certificate_parser_survives_mutation(ecdsa_der: bytes, ncs2: RuleEngine) -> None:
    """A server sends these bytes. A bad certificate is an Exception, which the TLS probe turns
    into "Cert parse error", and never a panic, which would pass through its handler."""
    slh_dsa, composite, unknown = "2.16.840.1.101.3.4.3.24", "1.3.6.1.5.5.7.6.49", "1.3.6.1.4.1.99999.1.2"
    seeds = [ecdsa_der, *(
        x509.load_pem_x509_certificate(_pem(ecdsa_der, signature=oid, key=oid).encode("ascii"))
        .public_bytes(serialization.Encoding.DER) for oid in (slh_dsa, composite, unknown)
    )]
    generator = random.Random(1234)
    read = 0
    for _ in range(2000):
        data = bytearray(generator.choice(seeds))
        for _ in range(generator.randint(1, 4)):
            data[generator.randrange(len(data))] = generator.randrange(256)
        if generator.random() < 0.1:
            data = data[: generator.randrange(len(data) + 1)]
        body = base64.encodebytes(bytes(data)).decode("ascii")
        try:
            certificate = parse_certificate_pem(
                f"-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n", ncs2)
        except Exception:
            continue
        read += 1
        assert certificate.sig_algo and certificate.pub_key_algo
        assert "Unknown OID" not in (certificate.sig_algo, certificate.pub_key_algo)
    assert read > 100  # the mutations reach past the DER reader


def _root_finding(engine: RuleEngine, key: str, level: str) -> HostFinding:
    finding = HostFinding(
        target=Target(hostname="x.example", port=443, classification=level), service="tls",
        tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
    )
    leaf = CertificateData(
        fingerprint_sha256="a" * 64, subject_cn="x.example", issuer="CN=Root", usages=[],
        not_before=datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
        not_after=datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC),
        pub_key_algo="ECDSA", pub_key_size=384, pub_key_curve="secp384r1",
        sig_algo="ecdsa-with-SHA384", sig_hash="sha384",
        sig_classification=engine.classify_signature("ecdsa-with-SHA384"),
    )
    root = CertificateData(
        fingerprint_sha256="b" * 64, subject_cn="Root", issuer="CN=Root", usages=[],
        not_before=datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
        not_after=datetime.datetime(2036, 1, 1, tzinfo=datetime.UTC),
        pub_key_algo=key, sig_algo=key, is_self_signed=True, is_ca=True,
        sig_classification=engine.classify_signature(key),
    )
    finding.certificate_fingerprints = ["a" * 64, "b" * 64]
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {"a" * 64: leaf, "b" * 64: root}, engine)
    return finding


@pytest.mark.parametrize("key, barred", [
    ("SLH-DSA-SHA2-128s", True), ("SLH-DSA-SHAKE-192f", True),
    ("SLH-DSA-SHA2-256s", False), ("SLH-DSA-SHAKE-256f", False),
])
@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_an_slh_dsa_root_below_advanced_is_not_accepted(ncs2: RuleEngine, key: str, barred: bool, level: str) -> None:
    # NCS2-5-1-3-1: PQC in a root only at the advanced level, also for a basic target.
    finding = _root_finding(ncs2, key, level)
    raised = any(item.startswith("root_key_type_not_accepted") for item in finding.rule_findings)
    assert raised == barred, finding.rule_findings


@pytest.mark.parametrize("key, expected", [
    ("SLH-DSA-SHA2-256s", "NOT_PAIRED"), ("SLH-DSA-SHAKE-256f", "NOT_PAIRED"),
    ("SLH-DSA-SHA2-128f", "NOT_ACCEPTED"), ("SLH-DSA-SHAKE-192s", "NOT_ACCEPTED"),
])
def test_an_slh_dsa_leaf_key_at_advanced_follows_its_parameter_set(ncs2: RuleEngine, key: str, expected: str) -> None:
    assert ncs2.for_target(Target(hostname="x", port=443, classification="advanced")).classify_public_key(key) == expected
    assert ncs2.classify_public_key(key) == "NOT_PAIRED"


@pytest.mark.parametrize("level, p256, rsa2048", [
    ("P", "NOT_APPROVED_AFTER_2030", "NOT_APPROVED_AFTER_2030"),
    ("S", "NOT_APPROVED_AFTER_2030", "NOT_APPROVED"),    # ISM-1763, ISM-1765
    ("TS", "NOT_APPROVED", "NOT_APPROVED"),              # ISM-1764, ISM-1765
])
def test_the_ism_judges_a_hybrid_signature_by_ism_1996(ism: RuleEngine, level: str, p256: str, rsa2048: str) -> None:
    # Either half approved meets ISM-1996, and hybrids are "not recommended": never APPROVED.
    engine = ism.for_target(Target(hostname="x", port=443, classification=level))
    for name in RFC_10073_COMPOSITE.values():
        if name.startswith(("MLDSA65-", "MLDSA87-")):
            assert engine.classify_signature(name) == "TRANSITIONAL", name
    assert engine.classify_signature("MLDSA44-ECDSA-P256-SHA256") == p256
    assert engine.classify_signature("MLDSA44-RSA2048-PSS-SHA256") == rsa2048
    assert engine.classify_signature("MLDSA44-RSA2048-PKCS15-SHA256") == rsa2048
    assert engine.classify_signature("MLDSA44-Ed25519-SHA512") == "NOT_APPROVED"
    # ML-DSA alone is judged as before.
    assert engine.classify_signature("ML-DSA-87") == "APPROVED"
    assert engine.classify_signature("ML-DSA-65") == "TRANSITIONAL"
    assert engine.classify_signature("SLH-DSA-SHA2-256s") == "NOT_APPROVED"


def test_composite_keys_count_as_post_quantum() -> None:
    keys = rule_files.post_quantum_signature_keys()
    for name in RFC_10073_COMPOSITE.values():
        assert any(name.upper().startswith(key + "-") for key in keys), name


# R21: an OpenSSH certificate of a security key type.
@pytest.mark.parametrize("name, base", [
    ("sk-ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com"),
    ("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"),
    ("ecdsa-sha2-nistp384-cert-v01@openssh.com", "ecdsa-sha2-nistp384"),
    ("ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"),
    # OpenSSH 10.6 names these two with "-cert" alone.
    ("ssh-mldsa44-ed25519-cert", "ssh-mldsa44-ed25519"),
    ("ssh-mldsa87-p384-cert", "ssh-mldsa87-p384"),
])
@pytest.mark.parametrize("profile_name", ["nca_ncs2", "asd_ism"])
def test_an_ssh_certificate_reads_as_its_base_key(name: str, base: str, profile_name: str) -> None:
    engine = RuleEngine(profile_name)
    assert engine.classify_ssh("host_keys", name) == engine.classify_ssh("host_keys", base)
    if "mldsa" in name:
        assert engine.classify_ssh("host_keys", name) != engine.unknown_class


def test_the_ncs2_security_key_certificates_are_not_accepted(ncs2: RuleEngine) -> None:
    # NCS2-4-5-2 lists neither security key type.
    assert ncs2.classify_ssh("host_keys", "sk-ssh-ed25519-cert-v01@openssh.com") == "NOT_ACCEPTED"
    assert ncs2.classify_ssh("host_keys", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com") == "NOT_ACCEPTED"


def test_a_bare_name_is_not_given_an_openssh_suffix(ncs2: RuleEngine) -> None:
    # Only a certificate name is tried again with @openssh.com.
    assert ncs2.classify_ssh("host_keys", "sk-ssh-ed25519") == ncs2.unknown_class


# ISM-1996: a hybrid SSH host key is judged as a hybrid certificate signature is.
@pytest.mark.parametrize("level", ["P", "S", "TS"])
@pytest.mark.parametrize("name, expected", [
    ("ssh-mldsa87-p384", "TRANSITIONAL"),
    ("ssh-mldsa44-ed25519", "NOT_APPROVED"),
    ("ssh-mldsa44-ed25519@openssh.com", "NOT_APPROVED"),
    ("ssh-mldsa-87", "APPROVED"),
    ("ssh-mldsa-44", "NOT_APPROVED"),
])
def test_the_ism_judges_a_hybrid_ssh_host_key_by_ism_1996(
    ism: RuleEngine, level: str, name: str, expected: str,
) -> None:
    engine = ism.for_target(Target(hostname="x", port=22, classification=level))
    assert engine.classify_ssh("host_keys", name) == expected


# R12: IKE transforms named from the IANA IKEv2 registry.
def _transform(transform_type: int, transform_id: int, last: bool = False) -> bytes:
    return struct.pack(">BBHBBH", 0 if last else 3, 0, 8, transform_type, 0, transform_id)


@pytest.mark.parametrize("transform_type, transform_id, field, name", [
    (1, 24, "encryption", "ENCR_CAMELLIA_CTR"),
    (1, 25, "encryption", "ENCR_CAMELLIA_CCM_8"),
    (1, 26, "encryption", "ENCR_CAMELLIA_CCM_12"),
    (1, 27, "encryption", "ENCR_CAMELLIA_CCM_16"),
    (2, 8, "prf", "PRF_AES128_CMAC"),
    (3, 8, "integrity", "AUTH_AES_CMAC_96"),
    (4, 29, "dh_group", "brainpoolP384r1"),
    (4, 30, "dh_group", "brainpoolP512r1"),
])
def test_ike_transforms_are_named(transform_type: int, transform_id: int, field: str, name: str) -> None:
    observation = ike_probe.IKEObservation()
    ike_probe._parse_transforms(_transform(transform_type, transform_id, last=True), observation)
    assert getattr(observation, field) == name


@pytest.mark.parametrize("category, name, basic, advanced", [
    ("prf", "PRF_AES128_CMAC", "ACCEPTED", "NOT_ACCEPTED"),
    ("integrity", "AUTH_AES_CMAC_96", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("dh_groups", "brainpoolP384r1", None, None),
    ("dh_groups", "brainpoolP512r1", None, None),
])
def test_the_ncs2_tables_judge_the_new_ike_names(
    ncs2: RuleEngine, category: str, name: str, basic: str | None, advanced: str | None,
) -> None:
    advanced_engine = ncs2.for_target(Target(hostname="x", port=500, classification="advanced"))
    found_basic = ncs2.classify_ipsec(category, name)
    found_advanced = advanced_engine.classify_ipsec(category, name)
    assert found_basic != ncs2.unknown_class and found_advanced != ncs2.unknown_class
    if basic:
        assert (found_basic, found_advanced) == (basic, advanced)
