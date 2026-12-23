"""Which certificate signed which, and `pqc verify` against the scanner on the certificate rules."""
from __future__ import annotations

import datetime
import shutil
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

from pqc_scan import verify
from pqc_scan.models import CertificateData, HostFinding, Target
from pqc_scan.parsers import RuleEngine, parse_certificate_pem
from pqc_scan.scoring import Scorer

START = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
P256, P384, OTHER = (ec.generate_private_key(curve) for curve in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP384R1()))
RSA2048, ED448 = rsa.generate_private_key(65537, 2048), ed448.Ed448PrivateKey.generate()


def _pem(
    subject: str, issuer: str, key: Any, signer: Any, *, ca: bool = False, identified: bool = True, days: int = 90,
    digest: Any = hashes.SHA384, names: bool = True, address: bool = True, serial: int = 7, extra: str = "",
) -> str:
    def name(value: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])
    builder = (
        x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(key.public_key())
        .serial_number(serial).not_valid_before(START).not_valid_after(START + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
        .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True)
    )
    if identified:
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False)
    if names and not ca:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("x.example")]), False)
    if address:
        builder = builder.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            [x509.UniformResourceIdentifier("http://crl.example/a.crl")], None, None, None)]), False)
    if extra:
        builder = builder.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(extra), b"\x05\x00"), False)
    signed = builder.sign(signer, None if isinstance(signer, ed448.Ed448PrivateKey) else digest())
    return signed.public_bytes(serialization.Encoding.PEM).decode("ascii")


@pytest.fixture(scope="module")
def ncs2() -> RuleEngine:
    return RuleEngine("nca_ncs2")


def _read(engine: RuleEngine, *pems: str) -> list[CertificateData]:
    return [parse_certificate_pem(pem, engine) for pem in pems]


def _score(engine: RuleEngine, chain: list[CertificateData], level: str = "basic") -> HostFinding:
    known = {item.fingerprint_sha256: item for item in chain}
    finding = HostFinding(
        target=Target(hostname="x.example", classification=level), service="tls", tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1", pq_status="not_supported",
        certificate_fingerprints=list(known),
    )
    Scorer(engine).calculate_scores(finding, known, engine)
    return finding


@pytest.mark.parametrize("identified", [True, False])
def test_two_cas_of_one_name_are_told_apart(ncs2: RuleEngine, identified: bool) -> None:
    """The weaker one, first in the chain, did not sign the leaf: +10 for it was false."""
    leaf = _pem("leaf", "ca", P384, OTHER, identified=identified)
    old = _pem("ca", "root", P256, P384, ca=True, identified=identified)
    new = _pem("ca", "root", OTHER, P384, ca=True, identified=identified)
    chain = _read(ncs2, leaf, old, new)
    assert Scorer._signer(0, chain) is chain[2]
    assert "issuer_weaker" not in " ".join(_score(ncs2, chain).rule_findings)
    only_old = _score(ncs2, _read(ncs2, leaf, old)).rule_findings
    assert not any(line.startswith("certificate_issuer_weaker") for line in only_old)
    assert any("no certificate sent under its issuer's name is shown to have signed it" in line for line in only_old)


def test_a_link_certificate_does_not_sign_itself(ncs2: RuleEngine) -> None:
    """A CA that changes its key signs the new one with the old: one name twice, two keys."""
    link = _read(ncs2, _pem("root", "root", P384, P256, ca=True))[0]
    assert not link.is_self_signed and RuleEngine.certificate_role(1, link) == "intermediate"
    assert _read(ncs2, _pem("root", "root", P384, P384, ca=True))[0].is_self_signed
    chain = _read(ncs2, _pem("leaf", "root", P384, P384), _pem("root", "root", P384, P256, ca=True),
                  _pem("root", "root", P256, P256, ca=True))
    assert Scorer._signer(0, chain) is chain[1] and Scorer._signer(1, chain) is chain[2]
    assert "intermediate root, secp384r1 signed by secp256r1" in " ".join(_score(ncs2, chain).rule_findings)


def test_a_signature_the_library_cannot_check_goes_by_the_key_identifiers(ncs2: RuleEngine, monkeypatch) -> None:
    monkeypatch.setattr("pqc_scan.rfc5280.signed_by", lambda *_: None)
    named = _read(ncs2, _pem("leaf", "ca", P384, OTHER), _pem("ca", "ca", P256, P256, ca=True), _pem("ca", "ca", OTHER, OTHER, ca=True))
    assert Scorer._signer(0, named) is named[2]
    bare = _read(ncs2, _pem("leaf", "ca", P384, OTHER, identified=False), _pem("ca", "ca", OTHER, OTHER, ca=True))
    assert Scorer._signer(0, bare) is None


def test_the_checks_are_few_and_made_once(ncs2: RuleEngine, monkeypatch) -> None:
    asked: list[int] = []
    monkeypatch.setattr("pqc_scan.rfc5280.signed_by", lambda *_: asked.append(1) or False)
    chain = _read(ncs2, _pem("leaf", "ca", P384, OTHER), *(_pem("ca", "root", P256, P384, ca=True, serial=n) for n in range(1, 31)))
    _score(ncs2, chain)
    assert len(asked) == 4


def test_none_of_it_is_in_an_export(ncs2: RuleEngine) -> None:
    item = _read(ncs2, _pem("leaf", "ca", P384, OTHER))[0]
    assert not {"der", "signature_checks", "own_key_id", "signer_key_id", "no_revocation_available"} & set(item.model_dump())


# --- `pqc verify` works the same points out from OpenSSL ------------------------------------

CHAINS: dict[str, list[dict[str, Any]]] = {
    "clean": [{}, {}],
    "no address, no name": [{"address": False, "names": False}, {}],
    "ca without identifiers": [{}, {"identified": False}],
    "weak hash": [{"digest": hashes.SHA256}, {}],
    "long serial": [{"serial": 2**159 - 1}, {}],
    "long life": [{"days": 800}, {"days": 4000}],
    "nothing published": [{"address": False, "extra": "2.5.29.56"}, {}],
    "dates after 2050": [{}, {"days": 12000}],
}


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl program")
@pytest.mark.parametrize("level", ["basic", "advanced"])
@pytest.mark.parametrize("kind", CHAINS)
def test_verify_and_the_scanner_agree(ncs2: RuleEngine, level: str, kind: str) -> None:
    engine = ncs2.at(level)
    leaf_change, ca_change = CHAINS[kind]
    pairs = [(P384, P256), (P384, RSA2048), (RSA2048, P384), (ED448, P384), (P384, ED448)]
    for key, signer in pairs if level == "basic" else pairs[:1]:
        pems = [_pem("leaf", "ca", key, signer, **leaf_change), _pem("ca", "root", signer, P384, ca=True, **ca_change),
                _pem("root", "root", P384, P384, ca=True)]
        chain = _read(ncs2, *pems)
        known = {item.fingerprint_sha256: item for item in chain}
        finding = HostFinding(target=Target(hostname="x.example", classification=level), certificate_fingerprints=list(known))
        weights = engine.scoring["authentication"]
        own = chain[0]
        # The leaf's own size and curve come first, as calculate_scores lists them.
        if own.pub_key_size is not None and own.pub_key_algo == "RSA" and own.pub_key_size < engine.minimum_key_bits("RSA", "leaf"):
            finding.rule_findings.append(engine.cite("key_size_below_minimum"))
        scanner = sum(judge(finding, known, engine, weights, []) for judge in (
            Scorer._judge_by_role, Scorer._judge_hash_strength, Scorer._judge_issuer_strength, Scorer._judge_certificate_form))
        details = [verify.certificate_details(pem) for pem in pems]
        assert verify._certificate_points(engine, details, weights) == scanner, (key, signer, finding.rule_findings)


def test_verify_scores_by_the_profile_of_the_scan(tmp_path) -> None:
    path = tmp_path / "scan.json"
    path.write_text('{"profile": "nca_ncs2", "findings": []}')
    assert verify.scan_profile(path) == "nca_ncs2"
    path.write_text('{"findings": []}')
    assert verify.scan_profile(path) is None
