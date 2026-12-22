"""What a certificate shows of RFC 5280, the certificate profile, from its own bytes.

A fixed list of rules, each a MUST of the RFC with its section. It is not a full conformance
test: rules that need the CA's records (a serial number used once) or another connection (a
revocation list) cannot be read here. Nothing is fetched.
"""
from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID

_MAX_SERIAL_OCTETS = 20
_SEQUENCE, _INTEGER, _UTC_TIME, _GENERALIZED_TIME, _VERSION = 0x30, 0x02, 0x17, 0x18, 0xA0

# The extensions RFC 5280 defines (4.2.1 and 4.2.2). A critical one outside this list has to be
# refused by software that follows the RFC alone (4.2).
_DEFINED = {
    f"2.5.29.{number}" for number in (9, 14, 15, 17, 18, 19, 30, 31, 32, 33, 35, 36, 37, 46, 54)
} | {"1.3.6.1.5.5.7.1.1", "1.3.6.1.5.5.7.1.11"}

NOT_A_CA = "it signed another certificate and is not marked as a CA (RFC 5280, 4.2.1.9)"
NO_HOST_NAME = "no subject alternative name (RFC 5280, 4.2.1.6)"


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
        # An older version has no extensions, so every rule below would only say so again.
        return [*found, "the version is not 3 (RFC 5280, 4.1.2.1)"]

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
        if not signs and certificate.subject != certificate.issuer:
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
    if not identified and certificate.subject != certificate.issuer:
        found.append("no authority key identifier (RFC 5280, 4.2.1.1)")
    found += [
        f"critical extension {oid} is not one the RFC defines (RFC 5280, 4.2)"
        for oid, item in extensions.items() if item.critical and oid not in _DEFINED
    ]
    return found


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
