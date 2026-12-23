"""The hash of a certificate's signature against the key that signed it (R7, NCS2-5-1-10)."""
from __future__ import annotations

import datetime
import shutil

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pqc_scan import profile as rule_files
from pqc_scan.models import CertificateData, HostFinding, Target
from pqc_scan.parsers import RuleEngine, parse_certificate_pem
from pqc_scan.scoring import Scorer

WEAK = "certificate_hash_below_key_strength"
NOTE = "certificate_hash_strength"


@pytest.fixture(scope="module")
def ncs2() -> RuleEngine:
    return RuleEngine("nca_ncs2")


@pytest.fixture
def rules_copy(tmp_path, monkeypatch):
    target = tmp_path / "rules"
    shutil.copytree(rule_files.RULES_DIR, target, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(rule_files, "RULES_DIR", target)
    rule_files.common.cache_clear()
    yield target
    rule_files.common.cache_clear()


def _certificate(name: str, issuer: str, key: str, sig_hash: str | None, subject: bool = True) -> CertificateData:
    """`key` is a curve, or RSA. Every other rule is out of the way or the same in each test."""
    curve = None if key == "RSA" else key
    return CertificateData(
        fingerprint_sha256=name.ljust(64, "0"), subject_cn=name, issuer=f"CN={issuer}",
        subject=f"CN={name}" if subject else None, pub_key_algo="ECDSA" if curve else "RSA",
        pub_key_size=None if curve else 4096, pub_key_curve=curve, pub_key_exponent=None if curve else 65537,
        sig_algo="ecdsa-with-SHA384", sig_hash=sig_hash, is_self_signed=name == issuer,
    )


def _score(engine: RuleEngine, *chain: CertificateData, level: str = "basic") -> HostFinding:
    known = {item.fingerprint_sha256: item for item in chain}
    finding = HostFinding(
        target=Target(hostname="x.example", classification=level), service="tls", tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1", pq_status="not_supported",
        certificate_fingerprints=list(known),
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, known, engine)
    scorer.assign_readiness_band(finding)
    return finding


def _lines(finding: HostFinding, key: str) -> list[str]:
    return [item for item in finding.rule_findings if item.startswith(key + " ")]


@pytest.mark.parametrize("level", ["basic", "advanced"])
@pytest.mark.parametrize("key, sig_hash, weak", [
    ("RSA", "sha256", False), ("RSA", "shake128", False),
    ("secp384r1", "sha256", True), ("secp384r1", "sha384", False), ("secp384r1", "sha512", False),
    ("secp384r1", "shake128", True), ("secp384r1", "shake256", False),
    ("brainpoolP384r1", "sha256", True), ("brainpoolP384r1", "sha384", False),
    ("secp521r1", "sha384", True), ("secp521r1", "sha512", False),
    ("brainpoolP512r1", "sha384", True), ("brainpoolP512r1", "sha512", False),
])
def test_the_hash_is_held_against_the_signing_key(
    ncs2: RuleEngine, level: str, key: str, sig_hash: str, weak: bool,
) -> None:
    finding = _score(ncs2, _certificate("leaf", "ca", "secp384r1", sig_hash), _certificate("ca", "ca", key, "sha512"), level=level)
    assert bool(_lines(finding, WEAK)) == weak
    assert _lines(finding, NOTE) == []


def test_it_is_the_issuers_key_and_not_the_certificates_own(ncs2: RuleEngine) -> None:
    root = _certificate("root", "root", "RSA", "sha256")
    assert _lines(_score(ncs2, _certificate("leaf", "root", "secp521r1", "sha256"), root), WEAK) == []


def test_the_finding_names_the_certificate_and_costs_ten_once(ncs2: RuleEngine) -> None:
    root = _certificate("root", "root", "secp384r1", "sha384")
    clean = _score(ncs2, _certificate("leaf", "ca", "secp384r1", "sha384"), _certificate("ca", "root", "secp384r1", "sha384"), root)
    both = _score(ncs2, _certificate("leaf", "ca", "secp384r1", "sha256"), _certificate("ca", "root", "secp384r1", "sha256"), root)
    assert _lines(clean, WEAK) == []
    assert _lines(both, WEAK) == [
        f"{WEAK} (NCS2-5-1-10): leaf leaf, sha256 signed by a secp384r1 key; "
        "intermediate ca, sha256 signed by a secp384r1 key"
    ]
    assert both.authentication_score is not None and clean.authentication_score is not None
    assert both.authentication_score == clean.authentication_score + 10
    assert both.readiness_band == clean.readiness_band


def test_a_signer_that_was_not_sent_is_not_observed(ncs2: RuleEngine) -> None:
    finding = _score(ncs2, _certificate("leaf", "ca", "secp384r1", "sha384"), _certificate("ca", "root", "secp384r1", "sha256"))
    assert _lines(finding, WEAK) == []
    assert _lines(finding, NOTE) == [
        f"{NOTE} (NCS2-5-1-10) (not observed: intermediate ca, the certificate that signed it was not sent)"
    ]


def test_a_key_the_table_does_not_list_is_not_observed(ncs2: RuleEngine) -> None:
    finding = _score(ncs2, _certificate("leaf", "ca", "secp384r1", "sha256"), _certificate("ca", "ca", "secp256r1", "sha256"))
    assert _lines(finding, WEAK) == []
    assert "secp256r1" in _lines(finding, NOTE)[0]


def test_the_signer_is_found_by_name_and_not_by_place(ncs2: RuleEngine) -> None:
    leaf = _certificate("leaf", "ca", "secp384r1", "sha384")
    root, issuer = _certificate("root", "root", "secp521r1", "sha512"), _certificate("ca", "root", "secp384r1", "sha512")
    assert _lines(_score(ncs2, leaf, root, issuer), WEAK) == []
    stranger = _certificate("stranger", "stranger", "secp521r1", "sha512")
    lone = _score(ncs2, leaf, stranger)
    assert _lines(lone, WEAK) == [] and "leaf leaf" in _lines(lone, NOTE)[0]


def test_data_without_subjects_goes_by_place(ncs2: RuleEngine) -> None:
    leaf = _certificate("leaf", "ca", "secp384r1", "sha256")
    assert _lines(_score(ncs2, leaf, _certificate("ca", "ca", "secp384r1", "sha384", subject=False)), WEAK)


def test_a_certificate_sent_twice_did_not_sign_itself(ncs2: RuleEngine) -> None:
    leaf = _certificate("leaf", "ca", "secp384r1", "sha256", subject=False)
    assert Scorer._signer(0, [leaf, leaf]) is None


def test_a_signature_that_names_no_hash_is_not_asked(ncs2: RuleEngine) -> None:
    finding = _score(ncs2, _certificate("leaf", "elsewhere", "secp384r1", None))
    assert _lines(finding, WEAK) == [] and _lines(finding, NOTE) == []


def test_the_ism_has_no_such_rule() -> None:
    finding = _score(RuleEngine("asd_ism"), _certificate("leaf", "ca", "secp384r1", "sha256"),
                     _certificate("ca", "ca", "secp384r1", "sha384"), level="P")
    assert _lines(finding, WEAK) == [] and _lines(finding, NOTE) == []


def test_real_certificates_are_matched_by_subject_and_it_stays_out_of_exports(ncs2: RuleEngine) -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)

    def make(subject: str, issuer: str, algorithm: hashes.HashAlgorithm) -> CertificateData:
        def name(value: str) -> x509.Name:
            return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "A, B"), x509.NameAttribute(NameOID.COMMON_NAME, value)])
        built = (
            x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(key.public_key())
            .serial_number(1).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=90)).sign(key, algorithm)
        )
        return parse_certificate_pem(built.public_bytes(serialization.Encoding.PEM).decode("ascii"), ncs2)

    leaf, issuer = make("leaf", "ca", hashes.SHA256()), make("ca", "root", hashes.SHA384())
    assert len(_lines(_score(ncs2, leaf, issuer), WEAK)) == 1
    assert "subject" not in leaf.model_dump()


@pytest.mark.parametrize("key, names, problem", [
    ("secp384r1", ["sha3-84"], "certificate_hash_strength.secp384r1: sha3-84 is not in the hashes table"),
    ("secp348r1", ["sha384"], "certificate_hash_strength.secp348r1: not a key type"),
])
def test_a_misspelt_entry_stops_the_load(rules_copy, key: str, names: list[str], problem: str) -> None:
    path = rules_copy / "nca_ncs2.yaml"
    rules = yaml.safe_load(path.read_text(encoding="utf-8"))
    rules["certificate_hash_strength"] = {key: names}
    path.write_text(yaml.safe_dump(rules, sort_keys=False), encoding="utf-8")
    with pytest.raises(rule_files.ProfileError, match=problem):
        RuleEngine("nca_ncs2")


@pytest.mark.parametrize("size, sig_hash, weak", [
    (4096, "sha256", False), (7679, "sha256", False), (7680, "sha256", True), (7680, "sha384", False),
    (15360, "sha384", True), (16384, "sha512", False),
])
def test_a_large_rsa_key_needs_the_hash_of_its_strength(ncs2: RuleEngine, size: int, sig_hash: str, weak: bool) -> None:
    signer = _certificate("ca", "ca", "RSA", "sha512")
    signer.pub_key_size = size
    finding = _score(ncs2, _certificate("leaf", "ca", "secp384r1", sig_hash), signer)
    assert bool(_lines(finding, WEAK)) == weak and _lines(finding, NOTE) == []
