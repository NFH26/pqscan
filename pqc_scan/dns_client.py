"""A small DNS client: one question to one resolver, and the whole answer read back.

PQScan sends its own DNS queries for the domain checks, for the same reason the TLS and IKE
probes are hand-rolled: `pip install pqscan` needs no system packages. The TXT lookups need
nothing more than a question and the strings that come back. DNSSEC needs more: the EDNS0
"DNSSEC OK" bit, so that a resolver includes the signatures, and the owner name of each record,
to find where a zone starts. Both are here, and nothing else a full resolver library offers.

The client does not validate signatures. It reports what the resolver returned.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import struct
from dataclasses import dataclass, field

from pqc_scan.netutil import close_quietly

# Record types by their registered numbers (IANA "Resource Record (RR) TYPEs").
TYPES = {
    "SOA": 6, "TXT": 16, "OPT": 41, "DS": 43, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48,
    "NSEC3": 50, "NSEC3PARAM": 51, "HTTPS": 65,
}
NOERROR, SERVFAIL, NXDOMAIN = 0, 2, 3

# The EDNS0 payload size most resolvers now use (DNS Flag Day 2020): it fits one unfragmented
# datagram, and a larger answer is sent with TC set and fetched again over TCP.
EDNS_PAYLOAD = 1232
# "DNSSEC OK" (RFC 3225): ask the resolver to include RRSIG, DS and NSEC records.
DNSSEC_OK = 0x8000
# A name has at most 127 labels, so a reader that follows more pointers than this is looping.
_MAX_POINTERS = 127


@dataclass(frozen=True)
class Record:
    """One resource record: its owner name (lower case, no final dot; "" is the root)."""

    owner: str
    rtype: int
    data: bytes


@dataclass
class Answer:
    rcode: int
    answers: list[Record] = field(default_factory=list)
    authority: list[Record] = field(default_factory=list)

    def of(self, rtype: int, owner: str | None = None) -> list[Record]:
        """The answer records of this type, and of this owner when one is given."""
        return [
            record for record in self.answers
            if record.rtype == rtype and (owner is None or record.owner == owner)
        ]

    def signed(self, covered: int, owner: str | None = None) -> bool:
        """Is there a signature over the records of this type (and owner) in the answer?"""
        return any(
            len(record.data) >= 2 and struct.unpack(">H", record.data[:2])[0] == covered
            for record in self.of(TYPES["RRSIG"], owner)
        )


def encode_name(name: str) -> bytes:
    """A name in wire form. "." and "" are the root."""
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    return b"".join(
        bytes([len(label)]) + label for label in name.encode("idna").split(b".") if label
    ) + b"\x00"


def read_name(data: bytes, position: int) -> tuple[str, int]:
    """Read a name that may use compression pointers. Returns it and where the record goes on.

    A pointer must point back: a name that points forward, or at itself, is how a hostile
    answer makes a naive reader loop for ever.
    """
    labels: list[str] = []
    after: int | None = None
    pointers = 0
    while True:
        if position >= len(data):
            raise ValueError("truncated_name")
        length = data[position]
        if length == 0:
            return ".".join(labels).lower(), (position + 1 if after is None else after)
        if length & 0xC0 == 0xC0:
            if position + 1 >= len(data):
                raise ValueError("truncated_name")
            target = ((length & 0x3F) << 8) | data[position + 1]
            pointers += 1
            if target >= position or pointers > _MAX_POINTERS:
                raise ValueError("bad_name_pointer")
            if after is None:
                after = position + 2
            position = target
            continue
        if length & 0xC0:
            raise ValueError("bad_label_type")
        end = position + 1 + length
        if end > len(data):
            raise ValueError("truncated_name")
        labels.append(data[position + 1:end].decode("ascii", "replace"))
        position = end


def build_query(query_id: int, name: str, rtype: int, dnssec_ok: bool = False) -> bytes:
    """A recursive query for one name and type. With `dnssec_ok` it carries an EDNS0 OPT record
    with the DO bit, which is what makes a resolver return the DNSSEC records."""
    question = encode_name(name) + struct.pack(">HH", rtype, 1)
    if not dnssec_ok:
        return struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + question
    opt = b"\x00" + struct.pack(">HHIH", TYPES["OPT"], EDNS_PAYLOAD, DNSSEC_OK, 0)
    return struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 1) + question + opt


def parse_message(data: bytes, expected_id: int) -> Answer:
    """The answer and authority records of a response to our query.

    Anything that is not a well-formed response to this query raises ValueError: a reply with
    another id, a query echoed back, or records that run past the end of the datagram.
    """
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != expected_id:
        raise ValueError("dns_id_mismatch")
    flags, questions, answers, authorities = struct.unpack(">HHHH", data[2:10])
    if not flags & 0x8000:
        raise ValueError("dns_not_a_response")
    position = 12
    for _ in range(questions):
        _, position = read_name(data, position)
        position += 4
    result = Answer(rcode=flags & 0x000F)
    for section, count in ((result.answers, answers), (result.authority, authorities)):
        for _ in range(count):
            owner, position = read_name(data, position)
            if position + 10 > len(data):
                raise ValueError("truncated_record")
            rtype, _, _, length = struct.unpack(">HHIH", data[position:position + 10])
            position += 10
            if position + length > len(data):
                raise ValueError("truncated_record")
            section.append(Record(owner, rtype, data[position:position + length]))
            position += length
    return result


def _family(server: str) -> socket.AddressFamily:
    return socket.AF_INET6 if ipaddress.ip_address(server).version == 6 else socket.AF_INET


async def exchange(query: bytes, server: str, timeout: float) -> bytes:
    """Send a query over UDP, and again over TCP when the answer comes back truncated."""
    loop = asyncio.get_running_loop()
    sock = socket.socket(_family(server), socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        await loop.sock_connect(sock, (server, 53))
        await loop.sock_sendall(sock, query)
        data = await asyncio.wait_for(loop.sock_recv(sock, 4096), timeout)
    finally:
        sock.close()

    if len(data) >= 3 and data[2] & 0x02:   # TC: the answer did not fit in a datagram
        # The UDP read above is bounded but this retry was not, so a resolver that accepted
        # the connection and then stalled hung the whole scan with nothing above it to cancel.
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(server, 53)
            try:
                writer.write(struct.pack(">H", len(query)) + query)
                await writer.drain()
                size = struct.unpack(">H", await reader.readexactly(2))[0]
                data = await reader.readexactly(size)
            finally:
                await close_quietly(writer)
    return data


async def query(name: str, rtype: int, server: str, timeout: float, dnssec_ok: bool = False) -> Answer:
    """Ask the resolver one question and return what it said, whatever the response code."""
    query_id = int.from_bytes(os.urandom(2), "big")
    data = await exchange(build_query(query_id, name, rtype, dnssec_ok), server, timeout)
    return parse_message(data, query_id)


def system_resolver() -> str | None:
    """The first IPv4 nameserver in resolv.conf, or None when there is none.

    There is no fallback. Until 0.8.0 PQScan sent its DNS queries to 1.1.1.1 when it found no
    system resolver (Windows has no resolv.conf), a resolver nobody chose. Now the DNS checks
    read "not observed" and point at --resolver.
    """
    try:
        with open("/etc/resolv.conf") as handle:
            for line in handle:
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) > 1 and ":" not in parts[1]:
                        return parts[1]
    except OSError:
        pass
    return None


def resolver_address(value: str | None) -> str | None:
    """The resolver named with --resolver, as an IP address; None when none was named.
    Anything that is not an address stops the run: a name would need a resolver to find it."""
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError(f"--resolver takes an IP address, such as 1.1.1.1, not {value!r}") from None
