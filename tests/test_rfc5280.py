"""RFC 5280 rules a certificate shows from its own bytes (NCS2-5-1-8), and whether it names a
CRL or an OCSP responder (NCS2-6-2-6-2)."""
from __future__ import annotations

import datetime
import random
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID, ObjectIdentifier

from pqc_scan import rfc5280
from pqc_scan.models import CertificateData, HostFinding, Target
from pqc_scan.parsers import RuleEngine, parse_certificate_pem
from pqc_scan.scoring import Scorer

KEY = ec.generate_private_key(ec.SECP384R1())
START = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
CA_USAGE = {"key_cert_sign": True, "crl_sign": True}


def _usage(**on: bool) -> x509.KeyUsage:
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
             "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{name: on.get(name, False) for name in names})


def _crl() -> x509.CRLDistributionPoints:
    return x509.CRLDistributionPoints([x509.DistributionPoint(
        [x509.UniformResourceIdentifier("http://crl.example/ca.crl")], None, None, None)])


def _access(method: ObjectIdentifier) -> x509.AuthorityInformationAccess:
    return x509.AuthorityInformationAccess(
        [x509.AccessDescription(method, x509.UniformResourceIdentifier("http://ca.example/"))])


def _build(
    subject: str = "leaf", issuer: str = "ca", *, ca: bool = False, serial: int = 1,
    not_after: datetime.datetime = datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC),
    leave_out: tuple[str, ...] = (), basic_critical: bool = True, usage: dict[str, bool] | None = None,
    revocation: x509.ExtensionType | None = None, extra: x509.ExtensionType | None = None,
) -> x509.Certificate:
    """A certificate that breaks no rule, but for what the arguments change."""
    def name(value: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])
    builder = (
        x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(KEY.public_key())
        .serial_number(serial).not_valid_before(START).not_valid_after(not_after)
    )
    if usage is None:
        usage = CA_USAGE if ca else {"digital_signature": True}
    parts: dict[str, tuple[Any, bool]] = {
        "basic": (x509.BasicConstraints(ca=ca, path_length=None), basic_critical),
        "usage": (_usage(**usage), True),
        "subject_key": (x509.SubjectKeyIdentifier.from_public_key(KEY.public_key()), False),
        "authority_key": (x509.AuthorityKeyIdentifier.from_issuer_public_key(KEY.public_key()), False),
        "revocation": (revocation or _crl(), False),
    }
    if not ca:
        parts["names"] = (x509.SubjectAlternativeName([x509.DNSName("x.example")]), False)
    if extra is not None:
        parts["extra"] = (extra, True)
    for key, (value, critical) in parts.items():
        if key not in leave_out:
            builder = builder.add_extension(value, critical)
    return builder.sign(KEY, hashes.SHA384())


def _found(certificate: x509.Certificate) -> list[str]:
    return rfc5280.problems(certificate, certificate.not_valid_before_utc, certificate.not_valid_after_utc)


def _patched(certificate: x509.Certificate, old: bytes, new: bytes) -> x509.Certificate:
    """The same certificate with bytes the library would not write. Its signature no longer
    holds, and nothing here checks it."""
    der = certificate.public_bytes(serialization.Encoding.DER)
    assert der.count(old) == 1 and len(old) == len(new)
    return x509.load_der_x509_certificate(der.replace(old, new))


@pytest.mark.parametrize("certificate", [
    _build(), _build("ca", "root", ca=True), _build("root", "root", ca=True, leave_out=("authority_key",)),
    _build(serial=2**159 - 1), _build(not_after=datetime.datetime(2049, 12, 31, tzinfo=datetime.UTC)),
    _build(not_after=datetime.datetime(2050, 1, 1, tzinfo=datetime.UTC)),
    _build(leave_out=("basic", "usage", "subject_key")),
    # A server's own certificate with the CA flag, as `openssl req -x509` makes it.
    _build("x", "x", ca=True, leave_out=("usage", "authority_key")),
    # 4.2: a CA may use an extension the RFC does not define, and may mark it critical.
    _build(extra=x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4"), b"\x05\x00")),
])
def test_a_certificate_by_the_rfc_has_no_problem(certificate: x509.Certificate) -> None:
    assert _found(certificate) == []


@pytest.mark.parametrize("change, section, words", [
    ({"ca": True, "basic_critical": False}, "4.2.1.9", "not critical"),
    ({"ca": True, "leave_out": ("usage",)}, "4.2.1.3", "does not allow signing"),
    ({"ca": True, "usage": {"digital_signature": True}}, "4.2.1.3", "does not allow signing"),
    ({"ca": True, "leave_out": ("subject_key",)}, "4.2.1.2", "no subject key identifier"),
    ({"leave_out": ("authority_key",)}, "4.2.1.1", "no authority key identifier"),
    ({"usage": {"key_cert_sign": True}}, "4.2.1.9", "it is not a CA"),
])
def test_each_rule_is_found_alone(change: dict[str, Any], section: str, words: str) -> None:
    found = _found(_build(**change))
    assert len(found) == 1 and words in found[0] and found[0].endswith(f"(RFC 5280, {section})")


def test_an_authority_key_identifier_without_the_key_is_not_one() -> None:
    by_name = x509.AuthorityKeyIdentifier(None, [x509.DNSName("ca.example")], 7)
    certificate = _build(leave_out=("authority_key",))
    assert "4.2.1.1" in _found(certificate)[0]
    builder = x509.CertificateBuilder().subject_name(certificate.subject).issuer_name(certificate.issuer)
    named = (builder.public_key(KEY.public_key()).serial_number(1).not_valid_before(START)
             .not_valid_after(certificate.not_valid_after_utc).add_extension(by_name, False).sign(KEY, hashes.SHA384()))
    assert "4.2.1.1" in _found(named)[0]


def test_the_serial_number_the_library_would_not_write() -> None:
    twenty = _build(serial=2**159 - 1)
    length = b"\x02\x14\x7f" + b"\xff" * 19
    assert _found(twenty) == []
    # The same 20 bytes with the sign bit set are a negative number.
    assert "not positive" in _found(_patched(twenty, length, b"\x02\x14\x80" + b"\xff" * 19))[0]

    class Long:
        serial_number = 2**159
        tbs_certificate_bytes = twenty.tbs_certificate_bytes
        version, subject, issuer, extensions = twenty.version, twenty.subject, twenty.issuer, twenty.extensions

    found = rfc5280.problems(Long(), START, START)  # type: ignore[arg-type]
    assert found == ["the serial number is longer than 20 bytes (RFC 5280, 4.1.2.2)"]


def test_a_date_before_2050_in_the_long_format() -> None:
    certificate = _build(not_after=datetime.datetime(2050, 6, 1, tzinfo=datetime.UTC))
    assert rfc5280.validity_tags(certificate.tbs_certificate_bytes) == (0x17, 0x18)
    found = _found(_patched(certificate, b"20500601000000Z", b"20490601000000Z"))
    assert found == ["a validity date is in the wrong time format (RFC 5280, 4.1.2.5)"]


@pytest.mark.parametrize("issuer, found", [
    ("ca", ["no authority key identifier (RFC 5280, 4.2.1.1)"]), ("leaf", []),
])
def test_an_older_version_is_no_problem_but_what_it_cannot_carry_is(issuer: str, found: list[str]) -> None:
    """4.1.2.1 asks for version 3 only "when extensions are used". 4.2.1.1 asks every certificate
    a CA issues for an extension."""
    built = _build("leaf", issuer)

    class Old:
        serial_number, version = 1, x509.Version.v1
        tbs_certificate_bytes, subject, issuer = built.tbs_certificate_bytes, built.subject, built.issuer

        @property
        def extensions(self) -> None:
            raise AssertionError("an older version has none to read")

    assert rfc5280.problems(Old(), START, START) == found  # type: ignore[arg-type]


@pytest.mark.parametrize("extension, there", [
    (_crl(), True), (_access(AuthorityInformationAccessOID.OCSP), True),
    (_access(AuthorityInformationAccessOID.CA_ISSUERS), False), (None, False),
])
def test_a_revocation_address_is_a_crl_or_an_ocsp_responder(extension: x509.ExtensionType | None, there: bool) -> None:
    certificate = _build(revocation=extension) if extension else _build(leave_out=("revocation",))
    assert rfc5280.has_revocation_address(certificate) is there


def test_the_der_reader_never_raises_and_never_reads_past_the_end() -> None:
    good = _build().tbs_certificate_bytes
    rng = random.Random(5280)
    for length in range(len(good)):
        rfc5280.validity_tags(good[:length])
    for _ in range(20000):
        broken = bytearray(good[:rng.randint(0, 200)] if rng.random() < 0.3 else good)
        for _ in range(rng.randint(1, 6)):
            if broken:
                broken[rng.randrange(min(len(broken), 220))] = rng.randrange(256)
        tags = rfc5280.validity_tags(bytes(broken))
        assert tags is None or len(tags) == 2
        rfc5280.validity_tags(rng.randbytes(rng.randint(0, 40)))
    assert rfc5280._read(b"\x30\x84\xff\xff\xff\xff", 0) is None
    assert rfc5280._read(b"\x30\x80\x00\x00", 0) is None     # no definite length
    assert rfc5280._read(b"\x1f\x81\x00\x00", 0) is None     # a tag of more than one byte


# --- In the score ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def ncs2() -> RuleEngine:
    return RuleEngine("nca_ncs2")


def _read(engine: RuleEngine, *certificates: x509.Certificate) -> list[CertificateData]:
    return [parse_certificate_pem(item.public_bytes(serialization.Encoding.PEM).decode("ascii"), engine) for item in certificates]


def _score(engine: RuleEngine, chain: list[CertificateData], level: str = "basic") -> HostFinding:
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


FORM, FORM_NOTE = "certificate_not_rfc5280", "certificate_rfc5280"
ADDRESS, ADDRESS_NOTE = "certificate_no_revocation_address", "certificate_revocation_address"
ALL = (FORM, FORM_NOTE, ADDRESS, ADDRESS_NOTE)


def test_a_clean_chain_says_nothing_and_each_finding_costs_ten_once(ncs2: RuleEngine) -> None:
    clean = _score(ncs2, _read(ncs2, _build(), _build("ca", "root", ca=True)))
    assert not any(_lines(clean, key) for key in ALL)
    form = _score(ncs2, _read(ncs2, _build(leave_out=("authority_key", "names")),
                              _build("ca", "root", ca=True, leave_out=("subject_key",))))
    assert _lines(form, FORM) == [
        f"{FORM} (NCS2-5-1-8): leaf leaf, no authority key identifier (RFC 5280, 4.2.1.1), "
        "no subject alternative name (RFC 5280, 4.2.1.6); "
        "intermediate ca, a CA has no subject key identifier (RFC 5280, 4.2.1.2)"
    ]
    address = _score(ncs2, _read(ncs2, _build(leave_out=("revocation",)), _build("ca", "root", ca=True, leave_out=("revocation",))))
    assert _lines(address, ADDRESS) == [f"{ADDRESS} (NCS2-6-2-6-2): leaf leaf; intermediate ca"]
    assert clean.authentication_score is not None
    for finding in (form, address):
        assert finding.authentication_score == clean.authentication_score + 10
        assert finding.readiness_band == clean.readiness_band


def test_a_signer_that_is_not_a_ca(ncs2: RuleEngine) -> None:
    signer = _build("ca", "root", leave_out=("basic",))
    assert _lines(_score(ncs2, _read(ncs2, _build(), signer)), FORM) == [
        f"{FORM} (NCS2-5-1-8): intermediate ca, {rfc5280.NOT_A_CA}"
    ]
    # Another server certificate beside the chain signed nothing.
    assert _lines(_score(ncs2, _read(ncs2, _build(), _build("other", "ca"))), FORM) == []


def test_a_self_signed_certificate_is_not_asked_for_an_address(ncs2: RuleEngine) -> None:
    alone = _score(ncs2, _read(ncs2, _build("x", "x", leave_out=("revocation", "authority_key"))))
    assert not any(_lines(alone, key) for key in ALL)


def test_data_without_its_bytes_is_not_observed(ncs2: RuleEngine) -> None:
    exported = [CertificateData(**item.model_dump()) for item in _read(ncs2, _build())]
    finding = _score(ncs2, exported)
    assert _lines(finding, FORM) == _lines(finding, ADDRESS) == []
    for key in (FORM_NOTE, ADDRESS_NOTE):
        assert "(not observed: the certificate itself was not read: leaf leaf)" in _lines(finding, key)[0]


def test_the_ism_has_neither_rule() -> None:
    engine = RuleEngine("asd_ism")
    finding = _score(engine, _read(engine, _build(leave_out=("authority_key", "revocation"))), level="P")
    assert not any(_lines(finding, key) for key in ALL)


def test_a_certificate_whose_ca_publishes_nothing_is_not_asked_for_an_address(ncs2: RuleEngine) -> None:
    """noRevAvail (RFC 9608), which a CA certificate may not carry."""
    nothing = x509.UnrecognizedExtension(ObjectIdentifier("2.5.29.56"), b"\x05\x00")
    chain = _read(ncs2, _build(leave_out=("revocation",), extra=nothing), _build("ca", "root", ca=True))
    assert _lines(_score(ncs2, chain), ADDRESS) == []
    authority = _read(ncs2, _build(), _build("ca", "root", ca=True, leave_out=("revocation",), extra=nothing))
    assert _lines(_score(ncs2, authority), ADDRESS) == [f"{ADDRESS} (NCS2-6-2-6-2): intermediate ca"]


def test_a_finding_has_a_length_a_person_can_read(ncs2: RuleEngine) -> None:
    """The server chooses its certificates: the names in them, how many, and what they carry."""
    long = _read(ncs2, *(_build("n" * 60 + str(n), "ca", leave_out=("authority_key", "revocation"), serial=n + 1) for n in range(40)))
    long[0].subject_cn = "x" * 100_000
    finding = _score(ncs2, long)
    assert "and 30 more" in _lines(finding, FORM)[0] and "and 30 more" in _lines(finding, ADDRESS)[0]
    assert max(len(line) for line in finding.rule_findings) < 3000
    assert len(finding.rule_findings) < 60
