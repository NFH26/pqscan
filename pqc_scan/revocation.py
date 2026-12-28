"""Was a certificate revoked? Asked of its CA, by OCSP (RFC 6960) or a CRL (RFC 5280, 5).

Only with --revocation, because it sends requests to hosts the person running the scan did not
name: the addresses inside the certificates a server sent. A hostile server chooses those, so
every step is bounded:

- An address is used only if it is http or https and has nothing that could break a request.
- Its host must be on the public internet, unless the certificate came from a private address: a
  certificate must not be able to point a scan at the network it runs in. What counts is the
  address the scan was connected to, never the scanned name, whose DNS the server may control.
- An address this machine has itself, its own on the network or the internet included, is only
  asked where the certificate came from this machine. The connection shows it, before anything is
  sent. A public address that a router or a cloud keeps for this machine cannot be told from any
  other, and is asked.
- Link-local addresses and the known cloud metadata services are never asked.
- The CA's name is looked up once, and the connection goes to the address that was checked.
- A redirect is not followed. Each lookup has a time limit and each answer a size limit, and all
  the lookups for one host share one limit. Work that a limit cannot stop runs in a few threads
  of its own, so it cannot hold up the rest of the scan.
- An answer counts only if the CA signed it, it is about this certificate, and it is in date.

Anything else is "not observed" with the reason. No answer is ever read as "not revoked".
"""
from __future__ import annotations

import asyncio
import contextlib
import datetime
import ipaddress
import itertools
import logging
import re
import socket
import ssl
import urllib.parse
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import (
    AuthorityInformationAccessOID,
    ExtendedKeyUsageOID,
    ExtensionOID,
    SignatureAlgorithmOID,
)

from pqc_scan import rfc5280
from pqc_scan.netutil import close_all, close_quietly, has_address, own_address

_log = logging.getLogger(__name__)

LOOKUP_SECONDS = 3.0
HOST_SECONDS = 12.0
_CLOSE_SECONDS = 0.5         # for closing one connection
OCSP_BYTES = 64 * 1024
CRL_BYTES = 10 * 1024 * 1024
_HEAD_BYTES = 16 * 1024
_URL_CHARACTERS = 2048
_MOST_CERTIFICATES = 4
_MOST_ADDRESSES = 2       # of each kind, for one certificate
_CRLS_AT_ONCE = 4         # so the memory they take has a limit, whatever the number of hosts
_THREADS = 8              # more than the lists can take, so one is left for names and OCSP
_CLOCK_SKEW = datetime.timedelta(minutes=5)
_NO_NEXT_UPDATE = datetime.timedelta(days=1)

GOOD, REVOKED, NOT_OBSERVED = "good", "revoked", "not_observed"
FINDING, NOTE = "certificate_revoked", "certificate_revocation"

# What the library raises for bytes that are not what they should be.
_UNREADABLE = (
    ValueError, TypeError, KeyError, OverflowError, UnsupportedAlgorithm,
    x509.DuplicateExtension, x509.InvalidVersion, x509.UnsupportedGeneralNameType,
)

# Where clouds answer a virtual machine about itself, credentials included, outside link-local.
_METADATA = tuple(ipaddress.ip_network(text) for text in (
    "100.100.100.200/32",       # Alibaba Cloud
    "168.63.129.16/32",         # Azure, a public address
    "192.0.0.192/32",           # Oracle Cloud
    "fd00:c1::a9fe:a9fe/128",   # Oracle Cloud
    "fd00:ec2::/32",            # AWS
    "fd20:ce::254/128",         # Google Cloud
    "fd00:42::42/128",          # Scaleway
    "fd00:a9fe:a9fe::1/128",    # Akamai (Linode)
))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class LookupFailed(Exception):
    """A lookup that gave no usable answer. The text is the reason, in this tool's own words:
    nothing a server sent is repeated in a report."""


@dataclass
class Result:
    status: str
    source: str | None = None       # "OCSP" or "CRL"
    since: str | None = None        # the date of revocation
    reason: str | None = None       # why it was not observed


@dataclass
class RevocationChecker:
    """One scan's lookups. A certificate many hosts share is asked about once."""

    hosts: set[str] = field(default_factory=set)
    _answers: dict[str, Result] = field(default_factory=dict)
    _crls: asyncio.Semaphore = field(default_factory=lambda: asyncio.Semaphore(_CRLS_AT_ONCE))
    # Not asyncio's own threads: every name in the scan is looked up on those.
    _threads: ThreadPoolExecutor = field(default_factory=lambda: ThreadPoolExecutor(_THREADS, "revocation"))

    def close(self) -> None:
        """Drop what has not started. A thread cannot be stopped, so what has started ends by itself."""
        self._threads.shutdown(wait=False, cancel_futures=True)

    def _start(self, work: Callable[..., Any], *given: Any) -> Future[Any]:
        return self._threads.submit(work, *given)

    async def check(self, chain: list[bytes], peer: str | None, seconds: float) -> list[tuple[int, Result]]:
        """The answer for each certificate in `chain` (DER) that a CA above it could revoke, by
        its place in the chain, within `seconds` together. `peer` is the IP address that sent the
        chain; without one, only public addresses are asked."""
        asked: list[tuple[int, x509.Certificate, x509.Certificate | None]] = []
        parsed = [x509.load_der_x509_certificate(der) for der in chain]
        # Each step costs time and a server can send any number, so the first few are asked about.
        for index, certificate in enumerate(parsed):
            if len(asked) < _MOST_CERTIFICATES and not rfc5280.self_signed(certificate):
                named = [other for other in parsed if other is not certificate and other.subject == certificate.issuer]
                issuer = next((other for other in named[:_MOST_CERTIFICATES] if _issued(certificate, other)), None)
                asked.append((index, certificate, issuer))
        found: list[tuple[int, Result]] = []
        # A connection is closed once its answer is in `found`: the time can end during the close.
        opened: list[asyncio.StreamWriter] = []
        try:
            async with asyncio.timeout(max(0.0, min(seconds, HOST_SECONDS))):
                for index, certificate, issuer in asked:
                    found.append((index, await self._one(certificate, issuer, peer, opened)))
                    await close_all(opened, _CLOSE_SECONDS)
        except TimeoutError:
            pass
        finally:
            await close_all(opened, _CLOSE_SECONDS)
        late = Result(NOT_OBSERVED, reason="no time was left to ask")
        return found + [(index, late) for index, _, _ in asked[len(found):]]

    async def _one(self, certificate: x509.Certificate, issuer: x509.Certificate | None, peer: str | None,
                   opened: list[asyncio.StreamWriter]) -> Result:
        """The connection that gave the answer is left in `opened`, for the caller to close."""
        if rfc5280.says_no_revocation(certificate):
            return Result(NOT_OBSERVED, reason="its CA publishes nothing about it (RFC 9608)")
        if issuer is None:
            return Result(NOT_OBSERVED, reason="the certificate that signed it was not sent, so an answer cannot be checked")
        key = certificate.fingerprint(hashes.SHA256()).hex()
        if key in self._answers:
            return self._answers[key]
        responders, lists = addresses(certificate)
        if not responders and not lists:
            return Result(NOT_OBSERVED, reason="it names no http address to ask")
        why = ""
        for source, url in [("OCSP", url) for url in responders] + [("CRL", url) for url in lists]:
            try:
                async with asyncio.timeout(LOOKUP_SECONDS):
                    answer = await (self._ocsp if source == "OCSP" else self._crl)(url, certificate, issuer, peer, opened)
            except TimeoutError:
                why = f"{source}: no answer in time"
            except (OSError, ssl.SSLError, asyncio.IncompleteReadError):
                why = f"{source}: could not connect"
            except LookupFailed as error:
                why = f"{source}: {error}"
            except Exception as error:  # an answer nobody foresaw must not lose the whole host
                _log.warning("Revocation lookup failed: %s", type(error).__name__)
                why = f"{source}: the lookup failed"
            else:
                self._answers[key] = answer
                return answer
            await close_all(opened, _CLOSE_SECONDS)
        return Result(NOT_OBSERVED, reason=why)

    async def _ocsp(self, url: str, certificate: x509.Certificate, issuer: x509.Certificate, peer: str | None,
                    opened: list[asyncio.StreamWriter]) -> Result:
        # SHA-1 here names the CA and protects nothing. It is what responders answer (RFC 5019).
        request = ocsp.OCSPRequestBuilder().add_certificate(certificate, issuer, hashes.SHA1()).build()
        data = await self._fetch(url, OCSP_BYTES, peer, request.public_bytes(serialization.Encoding.DER), opened)
        return await asyncio.wrap_future(self._start(read_ocsp, data, request, issuer, _now()))

    async def _crl(self, url: str, certificate: x509.Certificate, issuer: x509.Certificate, peer: str | None,
                   opened: list[asyncio.StreamWriter]) -> Result:
        loop = asyncio.get_running_loop()
        await self._crls.acquire()
        reading: Future[Any] | None = None
        try:
            data = await self._fetch(url, CRL_BYTES, peer, None, opened)
            reading = self._start(read_crl, data, certificate, issuer, _now())
            return await asyncio.wrap_future(reading)
        finally:
            # When the time is up the wait ends and the thread does not, so its place among the
            # lists is given back only when the thread is done.
            if reading is None:
                self._crls.release()
            else:
                reading.add_done_callback(lambda _: self._give_back(loop))

    def _give_back(self, loop: asyncio.AbstractEventLoop) -> None:
        with contextlib.suppress(RuntimeError):     # the scan is over and its loop closed
            loop.call_soon_threadsafe(self._crls.release)

    async def _fetch(self, url: str, limit: int, peer: str | None, body: bytes | None = None,
                     opened: list[asyncio.StreamWriter] | None = None) -> bytes:
        """One HTTP exchange: the body of a 200 answer, or LookupFailed. With `opened`, the
        connection is put there and the caller closes it."""
        host, port, path, secure = split(url)
        address = await self._address(host, port, peer)
        self.hosts.add(host)
        here = LookupFailed("its host is the machine that runs the scan, and was not asked")
        if has_address(str(_unmapped(address))) and not _sent_by(address, peer):
            raise here
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.open_connection(address, port)
            if opened is not None:
                opened.append(writer)
            # Before TLS starts, so that not even its first message is sent.
            if not _may_ask(address, own_address(writer), peer):
                raise here
            if secure:
                await writer.start_tls(ssl.create_default_context(), server_hostname=host)
            named = f"[{host}]" if ":" in host else host
            named += "" if port == (443 if secure else 80) else f":{port}"
            # HTTP/1.0, so an answer is not sent in chunks.
            lines = [f"{'GET' if body is None else 'POST'} {path} HTTP/1.0", f"Host: {named}", "User-Agent: pqscan", "Connection: close"]
            if body is not None:
                lines += ["Content-Type: application/ocsp-request", f"Content-Length: {len(body)}"]
            writer.write("\r\n".join([*lines, "", ""]).encode("ascii") + (body or b""))
            await writer.drain()
            return await read_http(reader, limit)
        finally:
            if opened is None:
                await close_quietly(writer, _CLOSE_SECONDS)

    async def _address(self, host: str, port: int, peer: str | None) -> str:
        """The one address to connect to. It is used as it is: asking for the name again could give
        another answer than the one that was checked."""
        try:
            found = await asyncio.wrap_future(self._start(_resolved, host, port))
        except (OSError, UnicodeError):
            raise LookupFailed("its host was not found") from None
        usable = next((text for text in found if allowed(text, peer)), None)
        if usable is None:
            raise LookupFailed("its host is not on the public internet, and was not contacted")
        return usable


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def _issued(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    encoding = serialization.Encoding.DER
    return bool(rfc5280.signed_by(certificate.public_bytes(encoding), issuer.public_bytes(encoding)))


def addresses(certificate: x509.Certificate) -> tuple[list[str], list[str]]:
    """The OCSP and the CRL addresses a certificate names, http and https only, a few of each."""
    responders: list[str] = []
    lists: list[str] = []
    for item in certificate.extensions:
        if isinstance(item.value, x509.AuthorityInformationAccess):
            responders += [
                entry.access_location.value for entry in item.value
                if entry.access_method == AuthorityInformationAccessOID.OCSP
                and isinstance(entry.access_location, x509.UniformResourceIdentifier)
            ]
        elif isinstance(item.value, x509.CRLDistributionPoints):
            lists += [
                name.value for point in item.value if not point.reasons and not point.crl_issuer
                for name in point.full_name or [] if isinstance(name, x509.UniformResourceIdentifier)
            ]
    def usable(urls: list[str]) -> list[str]:
        return [url for url in dict.fromkeys(urls) if url.lower().startswith(("http://", "https://"))][:_MOST_ADDRESSES]
    return usable(responders), usable(lists)


def split(url: str) -> tuple[str, int, str, bool]:
    """Host, port, path with query, and whether it is https. LookupFailed for anything that is
    not a plain address, so nothing in it can add a line to the request."""
    if len(url) > _URL_CHARACTERS or not re.fullmatch(r"[\x21-\x7e]+", url):
        raise LookupFailed("the address is not a valid one")
    try:
        parts = urllib.parse.urlsplit(url)
        port, host = parts.port, parts.hostname
    except ValueError:
        raise LookupFailed("the address is not a valid one") from None
    if (
        parts.scheme not in ("http", "https") or not host or port == 0 or parts.username is not None
        or not re.fullmatch(r"[a-z0-9._-]{1,253}|[0-9a-f:.]{2,45}", host)
    ):
        raise LookupFailed("the address is not a valid one")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return host, port or (443 if parts.scheme == "https" else 80), path, parts.scheme == "https"


def _inner(address: Address) -> Address:
    """The IPv4 address inside an IPv6 one that only carries it."""
    if isinstance(address, ipaddress.IPv6Address):
        if address in _NAT64:
            return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        return address.ipv4_mapped or address.sixtofour or address
    return address


def _read(text: str) -> Address:
    return _inner(ipaddress.ip_address(text.partition("%")[0]))


def allowed(text: str, peer: str | None) -> bool:
    """May a lookup go to this IP address, for a certificate that came from the address `peer`?"""
    address = _read(text)
    if address.is_link_local or address.is_multicast or address.is_unspecified:
        return False      # most cloud metadata services among them, whatever the scanned host is
    if any(address in network for network in _METADATA):
        return False
    if address.is_global:
        return True
    if peer is None:
        return False
    sender = _read(peer)
    return sender.is_loopback if address.is_loopback else not sender.is_global


def _may_ask(address: str, own: str | None, peer: str | None) -> bool:
    """May a request go over this connection, from the address `own` to `address`? A connection to
    another host never has one address at both ends. One to this machine often has, but not always:
    Linux may use its first address to reach its second, so `has_address` is asked before this."""
    if own is None:
        return False
    return _unmapped(own) != _unmapped(address) or _sent_by(address, peer)


def _sent_by(address: str, peer: str | None) -> bool:
    """Did the certificate come from this machine, whose own address is `address`: from loopback,
    or from that same address?"""
    return peer is not None and (_read(peer).is_loopback or _unmapped(peer) == _unmapped(address))


def _unmapped(text: str) -> Address:
    """An IPv4 address written as IPv6 is the same address. One in 6to4 or NAT64 is not: many
    hosts can carry the same one."""
    address = ipaddress.ip_address(text.partition("%")[0])
    return getattr(address, "ipv4_mapped", None) or address


def _resolved(host: str, port: int) -> list[str]:
    return list(dict.fromkeys(str(item[4][0]) for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))


async def read_http(reader: asyncio.StreamReader, limit: int) -> bytes:
    """The body of an HTTP answer, of at most `limit` bytes. A declared length is only ever used
    to stop reading sooner."""
    data = bytearray()
    end = -1
    while end < 0:
        chunk = await reader.read(4096)
        data += chunk
        end = data.find(b"\r\n\r\n")
        if end < 0 and (not chunk or len(data) > _HEAD_BYTES):
            raise LookupFailed("the answer is not HTTP")
    head, body = bytes(data[:end]), data[end + 4:]
    status = re.match(rb"HTTP/1\.[01] ([0-9]{3})(?: |\r|$)", head)
    if status is None:
        raise LookupFailed("the answer is not HTTP")
    if status.group(1)[:1] == b"3":
        raise LookupFailed("the address redirects, which is not followed")
    if status.group(1) != b"200":
        raise LookupFailed(f"the server answered {status.group(1).decode()}")
    if re.search(rb"^transfer-encoding:", head, re.I | re.M):
        raise LookupFailed("the answer is in a form that is not read")
    declared = re.search(rb"^content-length:[ \t]*([0-9]{1,12})[ \t]*\r?$", head, re.I | re.M)
    length = int(declared.group(1)) if declared else None
    while length is None or len(body) < length:
        if len(body) > limit or (length or 0) > limit:
            raise LookupFailed("the answer is too large")
        chunk = await reader.read(65536)
        if not chunk:
            break
        body += chunk
    if length is not None and len(body) < length:
        raise LookupFailed("the answer was cut short")
    if len(body) > limit:
        raise LookupFailed("the answer is too large")
    return bytes(body if length is None else body[:length])


def _verifies(key: object, signature: bytes, data: bytes, algorithm: hashes.HashAlgorithm | None) -> bool:
    try:
        if isinstance(key, rsa.RSAPublicKey) and algorithm is not None:
            key.verify(signature, data, padding.PKCS1v15(), algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey) and algorithm is not None:
            key.verify(signature, data, ec.ECDSA(algorithm))
        elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            key.verify(signature, data)
        else:
            return False
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False
    return True


def _in_date(start: datetime.datetime, end: datetime.datetime | None, now: datetime.datetime) -> bool:
    return start <= now + _CLOCK_SKEW and now - _CLOCK_SKEW <= (end or start + _NO_NEXT_UPDATE)


def _responder_keys(response: ocsp.OCSPResponse, issuer: x509.Certificate, now: datetime.datetime) -> list[object]:
    """The keys that may sign this answer: the CA's own, and that of a certificate the CA issued
    for the purpose (RFC 6960, 4.2.2.2)."""
    keys: list[object] = [issuer.public_key()]
    for certificate in response.certificates[:_MOST_CERTIFICATES]:
        try:
            purposes = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            continue
        if (
            ExtendedKeyUsageOID.OCSP_SIGNING in purposes
            and certificate.not_valid_before_utc <= now + _CLOCK_SKEW and now - _CLOCK_SKEW <= certificate.not_valid_after_utc
            and _issued(certificate, issuer)
        ):
            keys.append(certificate.public_key())
    return keys


def read_ocsp(data: bytes, request: ocsp.OCSPRequest, issuer: x509.Certificate, now: datetime.datetime) -> Result:
    """What an OCSP answer says about the certificate asked for."""
    try:
        response = ocsp.load_der_ocsp_response(data)
        if response.response_status is not ocsp.OCSPResponseStatus.SUCCESSFUL:
            raise LookupFailed("the responder gave no answer about it")
        if response.signature_algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS:
            raise LookupFailed("the signature on the answer is of a kind that is not checked")
        signed = any(
            _verifies(key, response.signature, response.tbs_response_bytes, response.signature_hash_algorithm)
            for key in _responder_keys(response, issuer, now)
        )
        if not signed:
            raise LookupFailed("the answer is not signed by the CA")
        for single in itertools.islice(response.responses, 64):
            if (
                single.serial_number != request.serial_number or single.hash_algorithm.name != request.hash_algorithm.name
                or single.issuer_key_hash != request.issuer_key_hash or single.issuer_name_hash != request.issuer_name_hash
            ):
                continue
            if not _in_date(single.this_update_utc, single.next_update_utc, now):
                raise LookupFailed("the answer is out of date")
            if single.certificate_status is ocsp.OCSPCertStatus.REVOKED:
                when = single.revocation_time_utc
                return Result(REVOKED, "OCSP", when.date().isoformat() if when else None)
            if single.certificate_status is ocsp.OCSPCertStatus.GOOD:
                return Result(GOOD, "OCSP")
            raise LookupFailed("the responder does not know it")
    except _UNREADABLE:
        raise LookupFailed("the answer cannot be read") from None
    raise LookupFailed("the answer is about another certificate")


def read_crl(data: bytes, certificate: x509.Certificate, issuer: x509.Certificate, now: datetime.datetime) -> Result:
    """What a CRL says about the certificate."""
    try:
        listed = x509.load_der_x509_crl(data)
        if listed.issuer != certificate.issuer:
            raise LookupFailed("the list is of another CA")
        key = issuer.public_key()
        if not isinstance(key, rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            raise LookupFailed("the signature on the list is of a kind that is not checked")
        if not listed.is_signature_valid(key):
            raise LookupFailed("the list is not signed by the CA")
        # nextUpdate is a MUST (RFC 5280, 5.1.2.5).
        if listed.next_update_utc is None or not _in_date(listed.last_update_utc, listed.next_update_utc, now):
            raise LookupFailed("the list is out of date")
        for item in listed.extensions:
            if isinstance(item.value, x509.IssuingDistributionPoint):
                if not _covers(item.value, certificate):
                    raise LookupFailed("the list does not cover it")
            elif item.critical or item.oid == ExtensionOID.DELTA_CRL_INDICATOR:
                raise LookupFailed("the list is of a kind that is not read")
        entry = listed.get_revoked_certificate_by_serial_number(certificate.serial_number)
        if entry is None:
            return Result(GOOD, "CRL")
        return Result(REVOKED, "CRL", entry.revocation_date_utc.date().isoformat())
    except _UNREADABLE:
        raise LookupFailed("the answer cannot be read") from None


def _covers(point: x509.IssuingDistributionPoint, certificate: x509.Certificate) -> bool:
    """Whether a list for part of a CA's certificates is the one for this certificate (RFC 5280,
    5.2.5). A CA may split its list, and a certificate missing from another part means nothing."""
    try:
        is_ca = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    if (
        point.indirect_crl or point.only_some_reasons or point.only_contains_attribute_certs or point.relative_name
        or (point.only_contains_user_certs and is_ca) or (point.only_contains_ca_certs and not is_ca)
    ):
        return False
    if not point.full_name:
        return True
    try:
        named = certificate.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return False
    # As sets of text: the server chose how many names there are on both sides, and comparing
    # each with each took minutes. Text, because the library's own names can be made to collide.
    return not _texts(point.full_name).isdisjoint(_texts([name for item in named for name in item.full_name or []]))


def _texts(names: list[x509.GeneralName]) -> set[str | bytes]:
    return {
        name.value if isinstance(name, x509.UniformResourceIdentifier) else name.value.public_bytes()
        for name in names if isinstance(name, x509.UniformResourceIdentifier | x509.DirectoryName)
    }
