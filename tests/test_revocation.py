"""--revocation: asking a certificate's CA, by OCSP or CRL, whether it was revoked."""
from __future__ import annotations

import asyncio
import contextlib
import datetime
import errno
import random
import socket
import ssl
import sys
import threading
import time
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import (
    AuthorityInformationAccessOID,
    ExtendedKeyUsageOID,
    NameOID,
    ObjectIdentifier,
)

from pqc_scan import probes, revocation
from pqc_scan.collectors import HostObservation
from pqc_scan.models import HostFinding, Target
from pqc_scan.netutil import has_address, own_address
from pqc_scan.parsers import RuleEngine
from pqc_scan.revocation import GOOD, NOT_OBSERVED, REVOKED, LookupFailed, Result, RevocationChecker
from pqc_scan.scoring import Scorer

NOW = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
DAY = datetime.timedelta(days=1)
DER = serialization.Encoding.DER
CA_KEY, KEY, STRANGER = (ec.generate_private_key(ec.SECP384R1()) for _ in range(3))
CRL_URL, OCSP_URL = "http://127.0.0.1:{port}/ca.crl", "http://127.0.0.1:{port}/ocsp"


def _name(value: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def _crl_points(*urls: str) -> x509.CRLDistributionPoints:
    return x509.CRLDistributionPoints([
        x509.DistributionPoint([x509.UniformResourceIdentifier(url)], None, None, None) for url in urls])


def _certificate(subject: str = "leaf", issuer: str = "ca", *, key: Any = KEY, signer: Any = CA_KEY, serial: int = 77,
                 crl: tuple[str, ...] = (), responder: str = "", ca: bool = False, purpose: Any = None,
                 end: datetime.datetime = NOW + 30 * DAY, extra: str = "") -> x509.Certificate:
    builder = (
        x509.CertificateBuilder().subject_name(_name(subject)).issuer_name(_name(issuer)).public_key(key.public_key())
        .serial_number(serial).not_valid_before(NOW - 60 * DAY).not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
    )
    if crl:
        builder = builder.add_extension(_crl_points(*crl), False)
    if responder:
        builder = builder.add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
            AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(responder))]), False)
    if purpose:
        builder = builder.add_extension(x509.ExtendedKeyUsage([purpose]), False)
    if extra:
        builder = builder.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(extra), b"\x05\x00"), False)
    return builder.sign(signer, hashes.SHA384())


CA = _certificate("ca", "ca", key=CA_KEY, ca=True)
LEAF = _certificate()


def _crl(*serials: int, signer: Any = CA_KEY, issuer: str = "ca", start: datetime.datetime = NOW - DAY,
         end: datetime.datetime = NOW + DAY, point: x509.IssuingDistributionPoint | None = None, delta: bool = False) -> bytes:
    builder = x509.CertificateRevocationListBuilder().issuer_name(_name(issuer)).last_update(start).next_update(end)
    for serial in serials:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(NOW - 3 * DAY).build())
    if point:
        builder = builder.add_extension(point, True)
    if delta:
        builder = builder.add_extension(x509.DeltaCRLIndicator(1), True)
    return builder.sign(signer, hashes.SHA384()).public_bytes(DER)


def _request(certificate: x509.Certificate = LEAF) -> ocsp.OCSPRequest:
    return ocsp.OCSPRequestBuilder().add_certificate(certificate, CA, hashes.SHA1()).build()


def _ocsp(status: ocsp.OCSPCertStatus = ocsp.OCSPCertStatus.GOOD, *, certificate: x509.Certificate = LEAF, signer: Any = CA_KEY,
          responder: x509.Certificate = CA, include: bool = False, start: datetime.datetime = NOW - DAY,
          end: datetime.datetime | None = NOW + DAY) -> bytes:
    if signer is STRANGER and responder is CA:
        responder = _certificate("ca", "ca", key=STRANGER, signer=STRANGER, ca=True)       # the library wants a match
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=certificate, issuer=CA, algorithm=hashes.SHA1(), cert_status=status, this_update=start, next_update=end,
        revocation_time=NOW - 3 * DAY if status is ocsp.OCSPCertStatus.REVOKED else None, revocation_reason=None,
    ).responder_id(ocsp.OCSPResponderEncoding.HASH, responder)
    if include:
        builder = builder.certificates([responder])
    return builder.sign(signer, hashes.SHA256()).public_bytes(DER)


# --- Reading an answer ----------------------------------------------------------------------


def test_a_crl_says_yes_or_no() -> None:
    assert revocation.read_crl(_crl(5), LEAF, CA, NOW) == Result(GOOD, "CRL")
    found = revocation.read_crl(_crl(5, 77), LEAF, CA, NOW)
    assert (found.status, found.source, found.since) == (REVOKED, "CRL", (NOW - 3 * DAY).date().isoformat())


def _part(**changes: Any) -> x509.IssuingDistributionPoint:
    values = {"full_name": None, "relative_name": None, "only_contains_user_certs": False, "only_contains_ca_certs": False,
              "only_some_reasons": None, "indirect_crl": False, "only_contains_attribute_certs": False, **changes}
    return x509.IssuingDistributionPoint(**values)


@pytest.mark.parametrize("data, reason", [
    (_crl(signer=STRANGER), "not signed by the CA"), (_crl(77, signer=STRANGER), "not signed by the CA"),
    (_crl(issuer="other"), "of another CA"), (_crl(start=NOW - 9 * DAY, end=NOW - DAY), "out of date"),
    (_crl(start=NOW + DAY, end=NOW + 2 * DAY), "out of date"), (_crl(delta=True), "of a kind that is not read"),
    (_crl(point=_part(only_contains_ca_certs=True)), "does not cover it"), (_crl(point=_part(indirect_crl=True)), "does not cover it"),
    # One part of a list a CA has split: the certificate names another part.
    (_crl(point=_part(full_name=[x509.UniformResourceIdentifier("http://ca.example/2.crl")])), "does not cover it"),
    (b"", "cannot be read"), (b"<html>", "cannot be read"), (_crl()[:-9], "cannot be read"),
])
def test_a_crl_that_proves_nothing_is_no_answer(data: bytes, reason: str) -> None:
    with pytest.raises(LookupFailed, match=reason):
        revocation.read_crl(data, LEAF, CA, NOW)


def test_the_right_part_of_a_split_list_is_read() -> None:
    leaf = _certificate(crl=("http://ca.example/1.crl",))
    part = _part(full_name=[x509.UniformResourceIdentifier("http://ca.example/1.crl")], only_contains_user_certs=True)
    assert revocation.read_crl(_crl(point=part), leaf, CA, NOW).status == GOOD


@pytest.mark.parametrize("status, expected", [(ocsp.OCSPCertStatus.GOOD, GOOD), (ocsp.OCSPCertStatus.REVOKED, REVOKED)])
def test_an_ocsp_answer_signed_by_the_ca_or_by_its_responder(status: ocsp.OCSPCertStatus, expected: str) -> None:
    assert revocation.read_ocsp(_ocsp(status), _request(), CA, NOW).status == expected
    responder = _certificate("ocsp", key=STRANGER, purpose=ExtendedKeyUsageOID.OCSP_SIGNING)
    delegated = _ocsp(status, signer=STRANGER, responder=responder, include=True)
    assert revocation.read_ocsp(delegated, _request(), CA, NOW).status == expected


_BY = {"signer": STRANGER, "include": True}


@pytest.mark.parametrize("data, reason", [
    (_ocsp(ocsp.OCSPCertStatus.UNKNOWN), "does not know it"),
    (_ocsp(signer=STRANGER), "not signed by the CA"), (_ocsp(ocsp.OCSPCertStatus.REVOKED, signer=STRANGER), "not signed by the CA"),
    # A certificate of the CA that is not for this purpose, is out of date, or is not the CA's.
    (_ocsp(responder=_certificate("web", key=STRANGER, purpose=ExtendedKeyUsageOID.SERVER_AUTH), **_BY), "not signed by the CA"),
    (_ocsp(responder=_certificate("old", key=STRANGER, purpose=ExtendedKeyUsageOID.OCSP_SIGNING, end=NOW - DAY), **_BY), "not signed"),
    (_ocsp(responder=_certificate("own", key=STRANGER, signer=STRANGER, purpose=ExtendedKeyUsageOID.OCSP_SIGNING), **_BY), "not signed"),
    (_ocsp(certificate=_certificate(serial=78)), "about another certificate"),
    (_ocsp(start=NOW - 9 * DAY, end=NOW - 2 * DAY), "out of date"), (_ocsp(start=NOW - 9 * DAY, end=None), "out of date"),
    (ocsp.OCSPResponseBuilder.build_unsuccessful(ocsp.OCSPResponseStatus.TRY_LATER).public_bytes(DER), "gave no answer"),
    (b"", "cannot be read"), (_ocsp()[:-5], "cannot be read"),
])
def test_an_ocsp_answer_that_proves_nothing_is_no_answer(data: bytes, reason: str) -> None:
    with pytest.raises(LookupFailed, match=reason):
        revocation.read_ocsp(data, _request(), CA, NOW)


def test_the_readers_survive_mutation() -> None:
    """Any bytes: LookupFailed, or an answer the CA did sign. The signature covers what is read,
    so a changed answer never turns into another verdict."""
    rng = random.Random(6960)
    request = _request()
    seeds: list[tuple[Any, bytes, str]] = [
        (lambda data: revocation.read_crl(data, LEAF, CA, NOW), _crl(5, 77, 9), REVOKED),
        (lambda data: revocation.read_crl(data, LEAF, CA, NOW), _crl(5, point=_part(only_contains_user_certs=True)), GOOD),
        (lambda data: revocation.read_ocsp(data, request, CA, NOW), _ocsp(ocsp.OCSPCertStatus.REVOKED), REVOKED),
        (lambda data: revocation.read_ocsp(data, request, CA, NOW), _ocsp(), GOOD),
    ]
    for _ in range(20000):
        read, seed, verdict = rng.choice(seeds)
        data = bytearray(seed)
        for _ in range(rng.randint(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        if rng.random() < 0.3:
            data = data[:rng.randint(0, len(data))]
        try:
            assert read(bytes(data)).status == verdict
        except LookupFailed as failed:
            assert len(str(failed)) < 100


# --- Where a lookup may go ------------------------------------------------------------------


@pytest.mark.parametrize("url", [
    "ftp://ca.example/a", "ldap://ca.example/a", "file:///etc/passwd", "http://", "http:///a", "http://ca.example:0/", "http://ca.example:99999/",
    "http://user:secret@ca.example/", "http://ca.example/a b", "http://ca.example/\r\nX: 1", "http://ca.example/é", "http://ca exa/",
    "http://[::1", "http://ca.example/" + "a" * 3000, "http://c%61.example/",
])
def test_an_address_that_is_not_plain_is_not_used(url: str) -> None:
    with pytest.raises(LookupFailed, match="not a valid one"):
        revocation.split(url)


def test_a_plain_address_is_taken_apart() -> None:
    assert revocation.split("http://CA.example/a/b.crl?x=1") == ("ca.example", 80, "/a/b.crl?x=1", False)
    assert revocation.split("https://[2001:db8::1]:8443") == ("2001:db8::1", 8443, "/", True)


@pytest.mark.parametrize("address, public, private, here", [
    # Asked for a certificate that came from a public address, a private one, and this machine.
    ("93.184.216.34", True, True, True), ("2606:4700::1111", True, True, True),
    ("10.0.0.1", False, True, True), ("192.168.1.1", False, True, True), ("100.64.0.1", False, True, True),
    ("fd00::1", False, True, True), ("::ffff:10.0.0.1", False, True, True), ("64:ff9b::a00:1", False, True, True),
    ("2002:a00:1::", False, True, True),
    ("127.0.0.1", False, False, True), ("::1", False, False, True), ("::ffff:127.0.0.1", False, False, True),
    # Never, whatever the scanned host is: the metadata service of a cloud, and no host at all.
    ("169.254.169.254", False, False, False), ("::ffff:169.254.169.254", False, False, False),
    ("fe80::1%en0", False, False, False), ("0.0.0.0", False, False, False), ("224.0.0.1", False, False, False),
    ("100.100.100.200", False, False, False), ("::ffff:100.100.100.200", False, False, False),
    ("168.63.129.16", False, False, False), ("::ffff:168.63.129.16", False, False, False),
    ("192.0.0.192", False, False, False), ("fd00:ec2::254", False, False, False), ("fd00:ec2::23", False, False, False),
    ("fd20:ce::254", False, False, False), ("fd00:c1::a9fe:a9fe", False, False, False),
    ("fd00:42::42", False, False, False), ("fd00:a9fe:a9fe::1", False, False, False),
    ("100.100.100.201", False, True, True), ("168.63.129.17", True, True, True), ("fd00:ec3::254", False, True, True),
])
def test_a_certificate_cannot_point_a_scan_at_a_private_network(address: str, public: bool, private: bool, here: bool) -> None:
    assert [revocation.allowed(address, peer) for peer in ("93.184.216.34", "10.9.9.9", "127.0.0.1")] == [public, private, here]
    assert revocation.allowed(address, "::ffff:10.9.9.9") == private and revocation.allowed(address, "::1") == here
    assert revocation.allowed(address, None) == public           # an address nobody recorded gives no right


def test_only_http_addresses_are_kept_and_a_few_of_them() -> None:
    leaf = _certificate(crl=("ldap://ca.example/a", *(f"http://ca.example/{n}" for n in range(9))), responder="HTTPS://ca.example/o")
    assert revocation.addresses(leaf) == (["HTTPS://ca.example/o"], ["http://ca.example/0", "http://ca.example/1"])


# --- The lookup itself, against a local server ----------------------------------------------


def _ok(body: bytes) -> bytes:
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body


def _look(answers: dict[str, Any], *, crl: bool = True, responder: bool = False, peer: str | None = "127.0.0.1",
          seconds: float = 10.0, times: int = 1) -> tuple[Result, RevocationChecker, list[bytes]]:
    """Ask about a leaf whose addresses are a local server's. An answer is bytes, or a coroutine
    function that is given the writer."""
    async def run() -> tuple[Result, RevocationChecker, list[bytes]]:
        seen: list[bytes] = []

        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                seen.append(head)
                answer = answers[head.split(b" ")[1].decode()]
                if callable(answer):
                    await answer(writer)
                else:
                    writer.write(answer)
                    await writer.drain()
            except (ConnectionError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        leaf = _certificate(crl=(CRL_URL.format(port=port),) if crl else (), responder=OCSP_URL.format(port=port) if responder else "")
        checker = RevocationChecker()
        try:
            for _ in range(times):
                found = await checker.check([leaf.public_bytes(DER), CA.public_bytes(DER)], peer, seconds)
        finally:
            server.close()
        assert [index for index, _ in found] == [0]                  # the CA signs itself
        return found[0][1], checker, seen

    return asyncio.run(run())


def test_a_lookup_finds_a_revoked_certificate_and_asks_once() -> None:
    found, checker, seen = _look({"/ca.crl": _ok(_crl(77))}, times=3)
    assert (found.status, found.source) == (REVOKED, "CRL")
    assert checker.hosts == {"127.0.0.1"} and len(seen) == 1
    assert seen[0].startswith(b"GET /ca.crl HTTP/1.0\r\nHost: 127.0.0.1:") and b"User-Agent: pqscan\r\n" in seen[0]


def test_ocsp_comes_first_and_the_list_is_asked_where_it_gives_no_answer() -> None:
    failed = ocsp.OCSPResponseBuilder.build_unsuccessful(ocsp.OCSPResponseStatus.UNAUTHORIZED).public_bytes(DER)
    found, _, seen = _look({"/ocsp": _ok(failed), "/ca.crl": _ok(_crl())}, responder=True)
    assert (found.status, found.source) == (GOOD, "CRL")
    assert [head.split(b" ")[0] for head in seen] == [b"POST", b"GET"]
    assert b"Content-Type: application/ocsp-request" in seen[0]


async def _silent(writer: asyncio.StreamWriter) -> None:
    await asyncio.sleep(30)


async def _endless(writer: asyncio.StreamWriter) -> None:
    writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
    while True:
        writer.write(b"\x30" * 65536)
        await writer.drain()


async def _endless_head(writer: asyncio.StreamWriter) -> None:
    writer.write(b"HTTP/1.1 200 OK\r\n")
    while True:
        writer.write(b"X: " + b"a" * 4000 + b"\r\n")
        await writer.drain()


@pytest.mark.parametrize("answer, reason", [
    (b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\n\r\n", "redirects"), (b"HTTP/1.1 404 Not Found\r\n\r\n", "answered 404"),
    (b"SSH-2.0-x\r\n\r\n", "not HTTP"), (b"", "not HTTP"), (_endless_head, "not HTTP"), (_endless, "too large"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n", "too large"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nabc", "cut short"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "a form that is not read"),
    (_ok(b"<html>"), "cannot be read"),
])
def test_a_bad_answer_is_not_observed(answer: Any, reason: str) -> None:
    found, _, _ = _look({"/ca.crl": answer})
    assert found.status == NOT_OBSERVED and reason in str(found.reason)


def test_a_server_that_says_nothing_costs_a_limited_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(revocation, "LOOKUP_SECONDS", 0.3)
    began = time.monotonic()
    found, _, _ = _look({"/ocsp": _silent, "/ca.crl": _silent}, responder=True)
    assert found.reason == "CRL: no answer in time" and time.monotonic() - began < 3
    began = time.monotonic()
    monkeypatch.setattr(revocation, "LOOKUP_SECONDS", 9.0)
    found, _, _ = _look({"/ca.crl": _silent}, seconds=0.3)
    assert found.reason == "no time was left to ask" and time.monotonic() - began < 3
    assert _look({}, seconds=-1.0)[0].status == NOT_OBSERVED


@pytest.mark.parametrize(("lookup", "host"), [(0.3, 10.0), (3.0, 0.3)], ids=["lookup", "host"])
@pytest.mark.parametrize("responder", [False, True], ids=["crl", "ocsp"])
def test_an_answer_is_kept_when_the_time_ends_during_the_close(
    monkeypatch: pytest.MonkeyPatch, lookup: float, host: float, responder: bool,
) -> None:
    """The time for one lookup, and the time for all those of a host."""
    closes: list[int] = []

    async def never(self: asyncio.StreamWriter) -> None:
        closes.append(1)
        await asyncio.get_running_loop().create_future()

    monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", never)
    monkeypatch.setattr(revocation, "LOOKUP_SECONDS", lookup)
    found, _, _ = _look({"/ocsp": _ok(_ocsp()), "/ca.crl": _ok(_crl(77))}, responder=responder, seconds=host)
    assert (found.status, found.source) == ((GOOD, "OCSP") if responder else (REVOKED, "CRL")) and closes


@pytest.mark.parametrize("peer", ["93.184.216.34", "10.0.0.1", None])
def test_only_a_certificate_from_this_machine_sends_a_lookup_to_it(peer: str | None) -> None:
    found, checker, seen = _look({"/ca.crl": _ok(_crl())}, peer=peer)
    assert "not on the public internet" in str(found.reason)
    assert seen == [] and checker.hosts == set()


def test_what_cannot_be_asked_says_why() -> None:
    def ask(*chain: x509.Certificate) -> list[str | None]:
        return [found.reason for _, found in asyncio.run(
            RevocationChecker().check([item.public_bytes(DER) for item in chain], "127.0.0.1", 5.0))]
    assert "was not sent" in str(ask(_certificate(crl=("http://127.0.0.1:1/",)))[0])
    assert ask(LEAF, CA) == ["it names no http address to ask"]
    assert "RFC 9608" in str(ask(_certificate(extra="2.5.29.56"), CA)[0])
    # A certificate with the CA's name and another key signed nothing.
    assert "was not sent" in str(ask(LEAF, _certificate("ca", "ca", key=STRANGER, signer=STRANGER, ca=True))[0])
    assert len(ask(*(_certificate(serial=n) for n in range(1, 40)))) == 4


def test_an_rsa_ca_signs_with_pkcs1() -> None:
    key = rsa.generate_private_key(65537, 2048)
    assert revocation._verifies(key.public_key(), key.sign(b"x", revocation.padding.PKCS1v15(), hashes.SHA256()), b"x", hashes.SHA256())
    assert not revocation._verifies(key.public_key(), b"y" * 256, b"x", hashes.SHA256())


# --- A server that controls its DNS ---------------------------------------------------------

PUBLIC = "93.184.216.34"


def _dns(monkeypatch: pytest.MonkeyPatch, *answers: list[str]) -> list[str]:
    """Every lookup of a name gets the next answer, and the last one again. Returns the names asked."""
    asked: list[str] = []

    def getaddrinfo(host: str, port: int, *_: Any, **__: Any) -> list[Any]:
        asked.append(host)
        return [(2, 1, 6, "", (address, port)) for address in answers[min(len(asked), len(answers)) - 1]]

    monkeypatch.setattr(revocation.socket, "getaddrinfo", getaddrinfo)
    return asked


def _connected(monkeypatch: pytest.MonkeyPatch, peer: str | None, url: str = "http://ca.example/ca.crl") -> list[str]:
    """The addresses the lookups for a certificate that came from `peer` try to reach."""
    reached: list[str] = []

    async def connect(host: str, port: int, **_: Any) -> Any:
        reached.append(host)
        raise ConnectionRefusedError

    monkeypatch.setattr(revocation.asyncio, "open_connection", connect)
    leaf = _certificate(crl=(url,))
    asyncio.run(RevocationChecker().check([leaf.public_bytes(DER), CA.public_bytes(DER)], peer, 5.0))
    return reached


@pytest.mark.parametrize("private", ["127.0.0.1", "10.0.0.5", "::1"])
def test_a_mixed_dns_answer_opens_nothing(monkeypatch: pytest.MonkeyPatch, private: str) -> None:
    for answer in ([PUBLIC, private], [private, PUBLIC]):
        _dns(monkeypatch, answer)
        assert _connected(monkeypatch, PUBLIC) == [PUBLIC]
    _dns(monkeypatch, [private])
    assert _connected(monkeypatch, PUBLIC) == []


def test_a_second_dns_answer_that_differs_opens_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _dns(monkeypatch, [PUBLIC], ["127.0.0.1"])
    assert _connected(monkeypatch, PUBLIC) == [PUBLIC]
    assert asked == ["ca.example"]              # once, and the scanned host's name never


@pytest.mark.parametrize("raw", [False, True])
def test_the_scan_records_the_address_its_certificates_came_from(monkeypatch: pytest.MonkeyPatch, tmp_path: Any, raw: bool) -> None:
    """The scanned name says a public address. The connection went to this machine, and that counts."""
    from local_tls import against, make_identity

    from pqc_scan import collectors, tls_probe

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*make_identity(tmp_path))
    if raw:
        flight = against(context, lambda port: tls_probe.probe_tls12_flight("localhost", port, [0xC02F, 0xC030]))
        assert flight.status == "supported" and flight.peer in ("127.0.0.1", "::1")
        return
    found = against(context, lambda port: collectors.NativeTLSCollector(timeout=5, no_pq_probe=True).collect_tls(
        Target(hostname="localhost", port=port)))
    assert found.pems and found.peer in ("127.0.0.1", "::1")


def test_certificates_from_the_raw_hello_count_as_from_where_it_went(monkeypatch: pytest.MonkeyPatch) -> None:
    """The name leads the first connection to this machine and the second, which brings the
    certificates, to a public address."""
    from local_tls import ScriptedServer

    from pqc_scan import collectors, tls_probe

    async def reach(self: Any, target: Target) -> Any:
        flight = tls_probe.FlightResult("supported", version="TLSv1.2", suite=0x009D, peer=PUBLIC)
        return ("AES256-GCM-SHA384", [LEAF.public_bytes(serialization.Encoding.PEM).decode()]), None, flight

    monkeypatch.setattr(collectors.NativeTLSCollector, "_reach_by_raw_hello", reach)
    server = ScriptedServer(["alert"])
    try:
        found = asyncio.run(collectors.NativeTLSCollector(timeout=3, no_pq_probe=True).collect_tls(
            Target(hostname="127.0.0.1", port=server.port)))
    finally:
        server.listener.close()
    assert found.pems and found.peer == PUBLIC


# --- This machine's own addresses -----------------------------------------------------------

LAN, OTHER = "192.168.7.5", "192.168.7.9"


@pytest.mark.parametrize("address, own, peer, may", [
    # Another host, whatever sent the certificate.
    (PUBLIC, LAN, PUBLIC, True), (OTHER, LAN, OTHER, True), ("2606:4700::1111", "2a00::5", None, True),
    # This machine's own address on the network, and on the internet.
    (LAN, LAN, OTHER, False), (PUBLIC, PUBLIC, "8.8.8.8", False), ("2a00::5", "2a00::5", "8.8.8.8", False),
    (PUBLIC, PUBLIC, None, False),
    # Each way to write one IPv4 address in IPv6, on each side.
    ("::ffff:" + LAN, LAN, OTHER, False), (LAN, "::ffff:" + LAN, OTHER, False),
    ("::ffff:" + LAN, "::ffff:" + LAN, OTHER, False), (LAN, LAN, "::ffff:" + OTHER, False),
    # The certificate came from this machine.
    (LAN, LAN, LAN, True), (LAN, LAN, "::ffff:" + LAN, True), (PUBLIC, PUBLIC, PUBLIC, True),
    ("127.0.0.1", "127.0.0.1", "127.0.0.1", True), (LAN, LAN, "127.0.0.1", True), (LAN, LAN, "::1", True),
    # Two hosts of one 6to4 site carry the same IPv4 address and are not one machine.
    ("2002:5db8:d822:1::1", "2002:5db8:d822:2::1", PUBLIC, True),
    # Nobody knows: nothing is sent.
    (PUBLIC, None, PUBLIC, False),
])
def test_an_address_at_both_ends_is_this_machine(address: str, own: str | None, peer: str | None, may: bool) -> None:
    assert revocation._may_ask(address, own, peer) is may


def _own(monkeypatch: pytest.MonkeyPatch, address: str, peer: str | None, scheme: str = "http") -> tuple[Result, bytes, int]:
    """Ask a CA whose name leads to `address`, which this machine has. A server on loopback stands
    in for it. Returns the answer, every byte the server was sent, and its connections."""
    heard, connections = bytearray(), 0
    real = asyncio.open_connection

    async def run() -> Result:
        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            nonlocal connections
            connections += 1
            heard.extend(await reader.read(4096))
            writer.write(_ok(_crl()))
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async def connect(host: str, _: int, **options: Any) -> Any:
            assert host == address
            reader, writer = await real("127.0.0.1", port, **options)
            told = {"sockname": (address, 50000), "peername": (address, 80)}
            get = writer.get_extra_info
            monkeypatch.setattr(writer, "get_extra_info", lambda name, default=None: told.get(name) or get(name, default))
            return reader, writer

        monkeypatch.setattr(revocation.asyncio, "open_connection", connect)
        leaf = _certificate(crl=(f"{scheme}://ca.example/ca.crl",))
        try:
            [(_, found)] = await RevocationChecker().check([leaf.public_bytes(DER), CA.public_bytes(DER)], peer, 5.0)
            await asyncio.sleep(0.05)
        finally:
            server.close()
        return found

    _dns(monkeypatch, [address])
    return asyncio.run(run()), bytes(heard), connections


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("address, peer", [(LAN, OTHER), (PUBLIC, "8.8.8.8"), ("::ffff:" + LAN, OTHER), ("2606:4700::1111", "8.8.8.8")])
def test_this_machine_is_sent_nothing_at_its_own_address(
    monkeypatch: pytest.MonkeyPatch, address: str, peer: str, scheme: str,
) -> None:
    found, heard, connections = _own(monkeypatch, address, peer, scheme)
    assert found.status == NOT_OBSERVED and "the machine that runs the scan" in str(found.reason)
    assert connections == 1 and heard == b""           # with https not even the TLS hello


@pytest.mark.parametrize("address, peer", [(LAN, LAN), (LAN, "127.0.0.1"), (PUBLIC, PUBLIC)])
def test_this_machine_is_asked_about_its_own_certificate(monkeypatch: pytest.MonkeyPatch, address: str, peer: str) -> None:
    found, heard, _ = _own(monkeypatch, address, peer)
    assert found == Result(GOOD, "CRL") and heard.startswith(b"GET /ca.crl")


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("address, peer", [(LAN, OTHER), ("::ffff:" + LAN, OTHER), (PUBLIC, "8.8.8.8"), (LAN, "192.168.7.6")])
def test_a_second_address_of_this_machine_is_not_connected_to(
    monkeypatch: pytest.MonkeyPatch, address: str, peer: str, scheme: str,
) -> None:
    """Linux reaches it from the first address, so the two ends of the connection differ."""
    asked: list[str] = []
    monkeypatch.setattr(revocation, "has_address", lambda text: asked.append(text) or True)
    monkeypatch.setattr(revocation, "own_address", lambda _: "192.168.7.6")
    found, heard, connections = _own(monkeypatch, address, peer, scheme)
    assert found.status == NOT_OBSERVED and "the machine that runs the scan" in str(found.reason)
    assert (connections, heard) == (0, b"") and set(asked) == {address.removeprefix("::ffff:")}


@pytest.mark.parametrize("address, peer", [(LAN, LAN), (LAN, "127.0.0.1"), ("::ffff:" + LAN, LAN)])
def test_a_second_address_is_asked_about_its_own_certificate(monkeypatch: pytest.MonkeyPatch, address: str, peer: str) -> None:
    monkeypatch.setattr(revocation, "has_address", lambda _: True)
    assert _own(monkeypatch, address, peer)[0] == Result(GOOD, "CRL")


def test_the_system_says_which_addresses_are_this_machines() -> None:
    mine = ["127.0.0.1"]
    if sys.platform == "linux":
        mine.append("127.0.0.2")                # a second address, which Linux reaches from the first
    for family, elsewhere in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        with contextlib.suppress(OSError), socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.connect((elsewhere, 9))       # sends nothing: it only picks the way out
            mine.append(probe.getsockname()[0])
    assert [address for address in mine if not has_address(address)] == []
    for address in ("192.0.2.1", "8.8.8.8", "2001:db8::1", "2606:4700::1111"):
        assert not has_address(address)


def test_an_address_that_cannot_be_told_counts_as_this_machines(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: Any) -> Any:
        raise OSError(errno.EMFILE, "too many open files")

    monkeypatch.setattr(socket, "socket", refuse)
    assert has_address(PUBLIC)


def test_the_system_gives_a_connection_to_its_own_address_that_address_at_both_ends() -> None:
    """What the check rests on, with this machine's real address on the network."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))            # sends nothing: it only picks the way out
        except OSError:
            pytest.skip("this machine is on no network")
        address = probe.getsockname()[0]

    async def run() -> tuple[str | None, bool]:
        server = await asyncio.start_server(lambda _, writer: writer.close(), address, 0)
        _, writer = await asyncio.open_connection(address, server.sockets[0].getsockname()[1])
        own = own_address(writer)
        writer.close()
        server.close()
        await asyncio.sleep(0.05)
        return own, revocation._may_ask(address, own, "8.8.8.8")

    assert asyncio.run(run()) == (address, False)


def test_https_is_still_spoken_to_a_ca(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    from local_tls import make_identity

    certificate, key = make_identity(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(_ok(b"body"))
        await writer.drain()
        writer.close()

    async def run(client: ssl.SSLContext) -> bytes:
        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setattr(revocation.ssl, "create_default_context", lambda: client)
        try:
            return await RevocationChecker()._fetch(f"https://127.0.0.1:{port}/", 100, "127.0.0.1")
        finally:
            server.close()
            await asyncio.sleep(0.05)                  # the server's side of the connection ends too

    trusting, strict = ssl.create_default_context(cafile=certificate), ssl.create_default_context()
    trusting.check_hostname = False                    # the test certificate has no subjectAltName
    assert asyncio.run(run(trusting)) == b"body"
    with pytest.raises(ssl.SSLCertVerificationError):
        asyncio.run(run(strict))


# --- Work that a time limit cannot stop -----------------------------------------------------


def _split_crl(names: list[x509.GeneralName]) -> bytes:
    builder = x509.CertificateRevocationListBuilder().issuer_name(_name("ca")).last_update(NOW - DAY).next_update(NOW + DAY)
    point = x509.IssuingDistributionPoint(names, None, False, False, None, False, False)
    return builder.add_extension(point, True).sign(CA_KEY, hashes.SHA256()).public_bytes(DER)


def test_a_list_with_very_many_names_is_read_in_a_short_time() -> None:
    """Each name was compared with each: these took over a minute, in a thread nothing stops."""
    named = [x509.UniformResourceIdentifier(f"http://a.example/{n}") for n in range(20_000)]
    leaf = _certificate(crl=tuple(f"http://b.example/{n}" for n in range(4_000)))
    began = time.monotonic()
    with pytest.raises(LookupFailed, match="does not cover"):
        revocation.read_crl(_split_crl(named), leaf, CA, NOW)
    assert time.monotonic() - began < 5
    ours = _certificate(crl=("http://a.example/7",))
    assert revocation.read_crl(_split_crl(named), ours, CA, NOW) == Result(GOOD, "CRL")


def test_a_list_named_by_a_directory_name_is_the_one_for_a_certificate_that_names_it() -> None:
    def leaf(name: str) -> x509.Certificate:
        point = x509.DistributionPoint([x509.DirectoryName(_name(name))], None, None, None)
        return (
            x509.CertificateBuilder().subject_name(_name("leaf")).issuer_name(_name("ca")).public_key(KEY.public_key())
            .serial_number(77).not_valid_before(NOW - DAY).not_valid_after(NOW + DAY)
            .add_extension(x509.CRLDistributionPoints([point]), False).sign(CA_KEY, hashes.SHA256())
        )
    listed = _split_crl([x509.DirectoryName(_name("part 1"))])
    assert revocation.read_crl(listed, leaf("part 1"), CA, NOW).status == GOOD
    with pytest.raises(LookupFailed, match="does not cover"):
        revocation.read_crl(listed, leaf("part 2"), CA, NOW)


def test_a_list_keeps_its_place_until_its_thread_is_done(monkeypatch: pytest.MonkeyPatch) -> None:
    done = threading.Event()
    reading: list[str] = []

    def slow(*_: Any) -> Result:
        reading.append(threading.current_thread().name)
        done.wait(20)
        return Result(GOOD, "CRL")

    async def fetch(self: Any, *_: Any) -> bytes:
        return b""

    async def run() -> None:
        checker = RevocationChecker()
        chains = [[_certificate(serial=n, crl=("http://ca.example/",)).public_bytes(DER), CA.public_bytes(DER)] for n in range(1, 8)]
        found = await asyncio.gather(*(checker.check(chain, PUBLIC, 5.0) for chain in chains))
        assert {answer.reason for [(_, answer)] in found} == {"CRL: no answer in time"}
        assert len(reading) == revocation._CRLS_AT_ONCE and checker._crls.locked()
        assert all(name.startswith("revocation") for name in reading)
        # The rest of the scan still gets its names looked up, and so do the lookups.
        await asyncio.wait_for(asyncio.to_thread(lambda: None), 2)
        await asyncio.wait_for(asyncio.wrap_future(checker._start(lambda: None)), 2)
        done.set()
        async with asyncio.timeout(5):
            while checker._crls.locked():
                await asyncio.sleep(0.01)
        checker.close()

    monkeypatch.setattr(revocation, "LOOKUP_SECONDS", 0.3)
    monkeypatch.setattr(revocation, "read_crl", slow)
    monkeypatch.setattr(RevocationChecker, "_fetch", fetch)
    try:
        asyncio.run(run())
    finally:
        done.set()


def test_a_scan_that_ends_first_leaves_no_error(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    done = threading.Event()
    monkeypatch.setattr(revocation, "LOOKUP_SECONDS", 0.2)
    monkeypatch.setattr(revocation, "read_crl", lambda *_: done.wait(10))
    found, checker, _ = _look({"/ca.crl": _ok(b"x")})
    assert found.reason == "CRL: no answer in time"
    done.set()
    checker._threads.shutdown(wait=True)
    assert not caplog.records


# --- In a scan ------------------------------------------------------------------------------


class _Told(RevocationChecker):
    async def check(self, chain: list[bytes], peer: str | None, seconds: float) -> list[tuple[int, Result]]:
        assert len(chain) == 2 and seconds > 0
        return [(0, self.told)]  # type: ignore[attr-defined]


def _scan(monkeypatch: pytest.MonkeyPatch, profile: str, told: Result | None) -> tuple[HostFinding, Scorer]:
    async def collect(self: Any, target: Target) -> HostObservation:
        return HostObservation(
            pems=[item.public_bytes(serialization.Encoding.PEM).decode() for item in (LEAF, CA)], tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1", supported_groups=["secp384r1"])

    async def no_groups(self: Any, *_: Any) -> tuple[list[str], str, list[str]]:
        return [], "not_supported", []

    monkeypatch.setattr(probes.NativeTLSCollector, "collect_tls", collect)
    monkeypatch.setattr(probes.NativeTLSCollector, "probe_pq_groups", no_groups)
    checker = None
    if told is not None:
        checker = _Told()
        checker.told = told  # type: ignore[attr-defined]
    engine, certificates = RuleEngine(profile), {}
    context = probes.ProbeContext(engine=engine, certificates=certificates, revocation=checker)
    finding = asyncio.run(probes.probe_tls(Target(hostname="x.example"), context))
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, certificates, engine)
    scorer.assign_readiness_band(finding)
    scorer.list_validation_failures(finding)
    return finding, scorer


@pytest.mark.parametrize("profile", ["asd_ism", "nca_ncs2"])
def test_a_revoked_certificate_is_a_failure_of_validation(monkeypatch: pytest.MonkeyPatch, profile: str) -> None:
    plain, _ = _scan(monkeypatch, profile, None)
    good, _ = _scan(monkeypatch, profile, Result(GOOD, "OCSP"))
    bad, scorer = _scan(monkeypatch, profile, Result(REVOKED, "OCSP", "2026-12-01"))
    assert "revocation" not in plain.observations and not any("revocation (" in line for line in plain.rule_findings)
    assert good.rule_findings == plain.rule_findings and good.authentication_score == plain.authentication_score
    lines = [line for line in bad.rule_findings if line.startswith("certificate_revoked")]
    assert len(lines) == 1 and lines[0].endswith(": leaf leaf, by OCSP, since 2026-12-01")
    assert plain.authentication_score is not None
    assert bad.authentication_score == min(100, plain.authentication_score + 20)
    assert bad.readiness_band == plain.readiness_band
    assert "certificate_revoked" in scorer.breaches(bad) and "certificate_revoked" not in scorer.breaches(good)
    assert bad.observations["revocation"] == [
        {"certificate": "leaf leaf", "status": "revoked", "source": "OCSP", "since": "2026-12-01"}]


@pytest.mark.parametrize("profile", ["asd_ism", "nca_ncs2"])
def test_no_answer_is_said_and_costs_nothing(monkeypatch: pytest.MonkeyPatch, profile: str) -> None:
    plain, _ = _scan(monkeypatch, profile, None)
    unread, scorer = _scan(monkeypatch, profile, Result(NOT_OBSERVED, reason="CRL: no answer in time"))
    extra = [line for line in unread.rule_findings if line not in plain.rule_findings]
    assert len(extra) == 1 and extra[0].startswith("certificate_revocation (")
    assert "(not observed: leaf leaf, CRL: no answer in time)" in extra[0]
    assert unread.authentication_score == plain.authentication_score
    assert "certificate_revoked" not in scorer.breaches(unread)


def test_a_scan_asks_nobody_unless_told_to() -> None:
    assert probes.ProbeContext(engine=RuleEngine("asd_ism")).revocation is None


@pytest.mark.parametrize("asked", [False, True])
def test_the_option_turns_it_on_and_the_reports_list_the_hosts(tmp_path: Any, monkeypatch: pytest.MonkeyPatch, asked: bool) -> None:
    import json

    from typer.testing import CliRunner

    from pqc_scan import cli

    async def probe(target: Target, context: probes.ProbeContext) -> HostFinding:
        assert (context.revocation is not None) == asked
        if context.revocation:
            context.revocation.hosts |= {"ocsp.ca.example", "crl.ca.example"}
        return HostFinding(target=target, not_testable_reason="timeout")

    monkeypatch.setattr(cli, "run_probe", probe)
    monkeypatch.chdir(tmp_path)
    options = ["scan", "x.example", "-y", "--profile", "asd_ism", "-o", "out", "--flat", *(["--revocation"] if asked else [])]
    ran = CliRunner().invoke(cli.app, options)
    assert "Wrote 6 file(s)" in ran.output
    cached = json.loads((tmp_path / ".pqc_cache" / "last_run.json").read_text())
    assert cached.get("revocation_hosts") == (["crl.ca.example", "ocsp.ca.example"] if asked else None)
    page = (tmp_path / "out" / "report.html").read_text()
    assert ("ocsp.ca.example" in page) == asked == ("Hosts asked whether a certificate was revoked" in page)
    assert ("ocsp.ca.example" in (tmp_path / "out" / "findings.json").read_text()) == asked


def test_a_key_error_of_an_older_library_reads_as_unreadable(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(_: bytes) -> None:
        raise KeyError("algorithm")

    monkeypatch.setattr(revocation.x509, "load_der_x509_crl", broken)
    with pytest.raises(LookupFailed, match="cannot be read"):
        revocation.read_crl(b"x", LEAF, CA, NOW)


def test_an_error_nobody_foresaw_does_not_lose_the_host(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_: Any) -> Result:
        raise RuntimeError("unforeseen")

    monkeypatch.setattr(revocation, "read_crl", broken)
    assert _look({"/ca.crl": _ok(b"x")})[0].reason == "CRL: the lookup failed"
