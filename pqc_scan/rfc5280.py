"""What a certificate shows of RFC 5280, the certificate profile, from its own bytes.

A fixed list of rules, each a MUST of the RFC with its section. Two things that look like rules
are not in it, because the RFC does not make them so: a version below 3 is allowed where there are
no extensions (4.1.2.1), and a CA may use an extension the RFC does not define, critical or not
(4.2, which only cautions about it). It is not a full conformance test: rules that need the CA's records (a serial number used once) or another connection (a
revocation list) cannot be read here. Nothing is fetched.
"""
from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID

_MAX_SERIAL_OCTETS = 20
_SEQUENCE, _INTEGER, _UTC_TIME, _GENERALIZED_TIME, _VERSION = 0x30, 0x02, 0x17, 0x18, 0xA0

# noRevAvail (RFC 9608): the CA says it will never publish whether this certificate was revoked.
_NO_REVOCATION_AVAILABLE = "2.5.29.56"

NOT_A_CA = "it signed another certificate and is not marked as a CA (RFC 5280, 4.2.1.9)"
NO_HOST_NAME = "no subject alternative name (RFC 5280, 4.2.1.6)"
NO_AUTHORITY_KEY = "no authority key identifier (RFC 5280, 4.2.1.1)"


def _read(data: bytes, start: int) -> tuple[int, int, int] | None:
    """One DER element at `start`: its tag, where its content starts and where it ends. None
    where the bytes are not a whole element with a one-byte tag and a definite length."""
    if start < 0 or start + 2 > len(data):
        return None
    tag, length, content = data[start], data[start + 1], start + 2
    if tag & 0x1F == 0x1F:
        return None
    if length & 0x80:
        octets = length & 0x7F
        if not 1 <= octets <= 4 or content + octets > len(data):
            return None
        length = int.from_bytes(data[content:content + octets], "big")
        content += octets
    return None if content + length > len(data) else (tag, content, content + length)


def validity_tags(tbs: bytes) -> tuple[int, int] | None:
    """The DER tags of notBefore and notAfter in a TBSCertificate, or None where the bytes do
    not hold them. The library gives the dates and not how they were written."""
    outer = _read(tbs, 0)
    if outer is None or outer[0] != _SEQUENCE:
        return None
    position = outer[1]
    first = _read(tbs, position)
    if first is not None and first[0] == _VERSION:
        position = first[2]
    # serialNumber, signature and issuer come before validity.
    for wanted in (_INTEGER, _SEQUENCE, _SEQUENCE):
        element = _read(tbs, position)
        if element is None or element[0] != wanted:
            return None
        position = element[2]
    validity = _read(tbs, position)
    if validity is None or validity[0] != _SEQUENCE:
        return None
    before = _read(tbs, validity[1])
    after = _read(tbs, before[2]) if before is not None else None
    if before is None or after is None or after[2] > validity[2]:
        return None
    return before[0], after[0]


def key_identifiers(certificate: x509.Certificate) -> tuple[str, str]:
    """The key identifiers a certificate carries, in hex: of the key that signed it (4.2.1.1) and
    of its own key (4.2.1.2). "" where it has none."""
    signer, own = "", ""
    if certificate.version is x509.Version.v3:
        for item in certificate.extensions:
            if isinstance(item.value, x509.AuthorityKeyIdentifier):
                signer = (item.value.key_identifier or b"").hex()
            elif isinstance(item.value, x509.SubjectKeyIdentifier):
                own = item.value.digest.hex()
    return signer, own


def signed_by(certificate: bytes, issuer: bytes) -> bool | None:
    """Whether the key in `issuer` made the signature on `certificate`, both in DER. None where the
    library cannot check a signature of that kind."""
    try:
        x509.load_der_x509_certificate(certificate).verify_directly_issued_by(x509.load_der_x509_certificate(issuer))
    except InvalidSignature:
        return False
    except (UnsupportedAlgorithm, TypeError, ValueError):
        return None
    return True


def self_signed(certificate: x509.Certificate) -> bool:
    """Whether a certificate is signed with its own key: it names itself as the issuer, and its
    key identifiers do not say otherwise. They do in the link certificates a CA makes when it
    changes its key, which have one name twice and two keys."""
    if certificate.subject != certificate.issuer:
        return False
    signer, own = key_identifiers(certificate)
    return not signer or not own or signer == own


def problems(
    certificate: x509.Certificate, not_before: datetime.datetime, not_after: datetime.datetime,
) -> list[str]:
    """The rules of RFC 5280 this certificate breaks, in words with the section. Rules that need
    its place in the chain (NOT_A_CA, NO_HOST_NAME) are the scorer's."""
    found: list[str] = []
    serial = certificate.serial_number
    if serial <= 0:
        found.append("the serial number is not positive (RFC 5280, 4.1.2.2)")
    elif serial.bit_length() // 8 + 1 > _MAX_SERIAL_OCTETS:
        found.append(f"the serial number is longer than {_MAX_SERIAL_OCTETS} bytes (RFC 5280, 4.1.2.2)")
    tags = validity_tags(certificate.tbs_certificate_bytes)
    if tags is not None and any(
        tag != (_UTC_TIME if when.year < 2050 else _GENERALIZED_TIME)
        for tag, when in zip(tags, (not_before, not_after), strict=True)
    ):
        found.append("a validity date is in the wrong time format (RFC 5280, 4.1.2.5)")
    if certificate.version is not x509.Version.v3:
        # The version itself breaks no rule. It cannot hold an extension, and one of them is a
        # MUST in every certificate a CA issues. A self-signed one may leave it out.
        return found if self_signed(certificate) else [*found, NO_AUTHORITY_KEY]

    extensions = {item.oid.dotted_string: item for item in certificate.extensions}
    basic = extensions.get(ExtensionOID.BASIC_CONSTRAINTS.dotted_string)
    usage = extensions.get(ExtensionOID.KEY_USAGE.dotted_string)
    is_ca = basic is not None and isinstance(basic.value, x509.BasicConstraints) and basic.value.ca
    signs = usage is not None and isinstance(usage.value, x509.KeyUsage) and usage.value.key_cert_sign
    if is_ca:
        if basic is not None and not basic.critical:
            found.append("a CA's basic constraints are not critical (RFC 5280, 4.2.1.9)")
        # The rule is for a key that signs other certificates. A self-signed one may sign none:
        # a server's own certificate often carries the CA flag by default.
        if not signs and not self_signed(certificate):
            found.append("a CA's key usage does not allow signing certificates (RFC 5280, 4.2.1.3)")
        if ExtensionOID.SUBJECT_KEY_IDENTIFIER.dotted_string not in extensions:
            found.append("a CA has no subject key identifier (RFC 5280, 4.2.1.2)")
    elif signs:
        found.append("the key usage allows signing certificates and it is not a CA (RFC 5280, 4.2.1.9)")
    authority = extensions.get(ExtensionOID.AUTHORITY_KEY_IDENTIFIER.dotted_string)
    identified = (
        authority is not None and isinstance(authority.value, x509.AuthorityKeyIdentifier)
        and authority.value.key_identifier is not None
    )
    # A self-signed certificate may leave it out.
    if not identified and not self_signed(certificate):
        found.append(NO_AUTHORITY_KEY)
    return found


def says_no_revocation(certificate: x509.Certificate) -> bool:
    """Whether the CA says it publishes nothing about revocation of this certificate (RFC 9608),
    so there is no address to name. A CA certificate may not carry it (section 2)."""
    if certificate.version is not x509.Version.v3:
        return False
    found = {item.oid.dotted_string: item.value for item in certificate.extensions}
    basic = found.get(ExtensionOID.BASIC_CONSTRAINTS.dotted_string)
    return _NO_REVOCATION_AVAILABLE in found and not (isinstance(basic, x509.BasicConstraints) and basic.ca)


def has_revocation_address(certificate: x509.Certificate) -> bool:
    """Whether the certificate says where to ask if it was revoked: a CRL distribution point
    with an address, or an OCSP responder. The address is not contacted."""
    for item in certificate.extensions:
        if isinstance(item.value, x509.CRLDistributionPoints):
            if any(isinstance(name, x509.UniformResourceIdentifier) for point in item.value for name in point.full_name or []):
                return True
        elif isinstance(item.value, x509.AuthorityInformationAccess) and any(
            entry.access_method == AuthorityInformationAccessOID.OCSP
            and isinstance(entry.access_location, x509.UniformResourceIdentifier) for entry in item.value
        ):
            return True
    return False
