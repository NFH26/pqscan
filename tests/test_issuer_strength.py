"""The key that signed a certificate against the key in it (NCS2-6-2-3-6)."""
from __future__ import annotations

import shutil

import pytest
import yaml

from pqc_scan import profile as rule_files
from pqc_scan.models import CertificateData, HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.scoring import Scorer

WEAK = "certificate_issuer_weaker_than_key"
NOTE = "certificate_issuer_strength"


@pytest.fixture(scope="module")
def ncs2() -> RuleEngine:
    return RuleEngine("nca_ncs2")


def _certificate(name: str, issuer: str, key: str) -> CertificateData:
    """`key` is a curve, or a key type with its size ("RSA 4096"; "RSA ?" where it was not read)."""
    kind, _, size = key.partition(" ")
    return CertificateData(
        fingerprint_sha256=name.ljust(64, "0"), subject_cn=name, issuer=f"CN={issuer}", subject=f"CN={name}",
        pub_key_algo=kind if size else "ECDSA", pub_key_size=int(size) if size.isdigit() else None,
        pub_key_curve=None if size else key, pub_key_exponent=65537 if kind == "RSA" else None,
        sig_algo="ecdsa-with-SHA512", sig_hash="sha512", is_self_signed=name == issuer,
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
@pytest.mark.parametrize("signer, key, weak", [
    ("RSA 4096", "secp384r1", True), ("RSA 7679", "secp384r1", True), ("RSA 7680", "secp384r1", False),
    ("RSA 8192", "secp521r1", True), ("RSA 15360", "secp521r1", False),
    ("RSA 3072", "RSA 4096", False), ("RSA 2048", "RSA 3072", True), ("RSA 512", "RSA 1024", True),
    ("secp384r1", "secp384r1", False), ("secp384r1", "brainpoolP384r1", False),
    ("secp384r1", "secp521r1", True), ("brainpoolP384r1", "brainpoolP512r1", True),
    ("secp521r1", "secp384r1", False), ("secp384r1", "RSA 4096", False),
    # P-256 is 128 bits, and Curve448 is 224 (NCS2-2-4-3-2 footnote 9).
    ("secp256r1", "secp384r1", True), ("secp384r1", "secp256r1", False), ("secp256r1", "RSA 4096", False),
    ("Ed448 456", "secp384r1", False), ("Ed448 456", "secp521r1", True), ("secp384r1", "Ed448 456", True),
])
def test_the_signing_key_is_held_against_the_key_it_signs(
    ncs2: RuleEngine, level: str, signer: str, key: str, weak: bool,
) -> None:
    finding = _score(ncs2, _certificate("leaf", "ca", key), _certificate("ca", "ca", signer), level=level)
    assert bool(_lines(finding, WEAK)) == weak
    assert _lines(finding, NOTE) == []


def test_the_finding_names_both_keys_and_costs_ten_once(ncs2: RuleEngine) -> None:
    # Only the intermediate's and root's keys differ between the two: both are accepted ones.
    clean = _score(ncs2, _certificate("leaf", "ca", "secp384r1"), _certificate("ca", "root", "secp384r1"),
                   _certificate("root", "root", "secp384r1"))
    weak = _score(ncs2, _certificate("leaf", "ca", "secp384r1"), _certificate("ca", "root", "RSA 7680"),
                  _certificate("root", "root", "RSA 4096"))
    assert _lines(weak, WEAK) == [
        f"{WEAK} (NCS2-6-2-3-6): intermediate ca, RSA 7680 signed by RSA 4096"
    ]
    assert weak.authentication_score is not None and clean.authentication_score is not None
    assert weak.authentication_score == clean.authentication_score + 10
    assert weak.readiness_band == clean.readiness_band
    twice = _score(ncs2, _certificate("leaf", "ca", "secp521r1"), _certificate("ca", "root", "secp384r1"),
                   _certificate("root", "root", "RSA 4096"))
    assert twice.authentication_score == weak.authentication_score
    assert len(_lines(twice, WEAK)) == 1 and _lines(twice, WEAK)[0].count("signed by") == 2


@pytest.mark.parametrize("signer, key, named", [
    ("secp224r1", "secp384r1", "secp224r1"), ("secp384r1", "secp224r1", "secp224r1"),
    ("RSA ?", "secp384r1", "RSA"), ("Ed25519 256", "secp384r1", "Ed25519 256"),
])
def test_a_key_the_table_does_not_list_is_not_observed(ncs2: RuleEngine, signer: str, key: str, named: str) -> None:
    finding = _score(ncs2, _certificate("leaf", "ca", key), _certificate("ca", "ca", signer))
    assert _lines(finding, WEAK) == []
    assert _lines(finding, NOTE) == [
        f"{NOTE} (NCS2-6-2-3-6) (not observed: leaf leaf, the profile gives no strength for {named})"
    ]


def test_a_signer_that_was_not_sent_is_not_observed(ncs2: RuleEngine) -> None:
    finding = _score(ncs2, _certificate("leaf", "ca", "secp384r1"))
    assert _lines(finding, WEAK) == []
    assert "the certificate that signed it was not sent" in _lines(finding, NOTE)[0]


def test_a_certificate_that_signs_itself_is_not_asked(ncs2: RuleEngine) -> None:
    finding = _score(ncs2, _certificate("alone", "alone", "secp256r1"))
    assert _lines(finding, WEAK) == [] and _lines(finding, NOTE) == []


def test_the_ism_has_no_such_rule() -> None:
    finding = _score(RuleEngine("asd_ism"), _certificate("leaf", "ca", "secp384r1"),
                     _certificate("ca", "ca", "RSA 4096"), level="P")
    assert _lines(finding, WEAK) == [] and _lines(finding, NOTE) == []


def test_both_strength_tables_agree(ncs2: RuleEngine) -> None:
    """A hash gives half its length, SHAKE128 128 bits and SHAKE256 256, and each row lists the
    accepted hashes that reach the strength the other table gives the key."""
    strengths = ncs2.rules["certificate_key_strength"]
    given = {"sha256": 128, "sha512-256": 128, "sha3-256": 128, "shake128": 128, "sha384": 192, "sha3-384": 192,
             "sha512": 256, "sha3-512": 256, "shake256": 256}
    table = ncs2.rules["certificate_hash_strength"]
    for row, names in table.items():
        key, _, size = row.partition(" ")
        needed = strengths["curves"].get(row) or strengths["sizes"][key][int(size or 3072)]
        assert set(names) == {name for name, bits in given.items() if bits >= needed}, row
    # Ed448 names no hash, and P-256 stays "not observed" there.
    assert set(strengths["curves"]) - set(table) == {"secp256r1", "ed448"}
    assert {f"RSA {size}" for size, bits in strengths["sizes"]["RSA"].items() if bits > 128} == {row for row in table if " " in row}


@pytest.mark.parametrize("table, problem", [
    ({"curves": {"secp348r1": 192}}, "certificate_key_strength.curves.secp348r1: not a key type"),
    ({"sizes": {"RSAA": {2048: 112}}}, "certificate_key_strength.sizes.RSAA: not a key type"),
])
def test_a_misspelt_key_stops_the_load(tmp_path, monkeypatch, table: dict, problem: str) -> None:
    target = tmp_path / "rules"
    shutil.copytree(rule_files.RULES_DIR, target, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(rule_files, "RULES_DIR", target)
    rule_files.common.cache_clear()
    try:
        path = target / "nca_ncs2.yaml"
        rules = yaml.safe_load(path.read_text(encoding="utf-8"))
        rules["certificate_key_strength"] = table
        path.write_text(yaml.safe_dump(rules, sort_keys=False), encoding="utf-8")
        with pytest.raises(rule_files.ProfileError, match=problem):
            RuleEngine("nca_ncs2")
    finally:
        rule_files.common.cache_clear()
