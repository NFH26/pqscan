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
import importlib
import ipaddress
import os
import socket
import struct
import sys
from dataclasses import dataclass, field
from typing import Any, Protocol

from pqc_scan.netutil import close_quietly, time_limit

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
        async with time_limit(timeout):
            data = await loop.sock_recv(sock, 4096)
    finally:
        sock.close()

    if len(data) >= 3 and data[2] & 0x02:   # TC: the answer did not fit in a datagram
        # The UDP read above is bounded but this retry was not, so a resolver that accepted
        # the connection and then stalled hung the whole scan with nothing above it to cancel.
        writer: asyncio.StreamWriter | None = None
        try:
            async with asyncio.timeout(timeout):
                reader, writer = await asyncio.open_connection(server, 53)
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


# Where the system keeps its resolvers, read where DNS libraries such as dnspython read them:
# the registry on Windows, resolv.conf everywhere else (macOS writes one from its own settings).
RESOLV_CONF = "/etc/resolv.conf"
TCPIP_PARAMETERS = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
NETWORK_ADAPTERS = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
DEVICES = r"SYSTEM\CurrentControlSet\Enum"
CONFIGFLAG_DISABLED = 0x1


def system_resolver() -> str | None:
    """The first IPv4 nameserver the system uses, or None when it really has none.

    There is no fallback. Until 0.8.0 PQScan sent its DNS queries to 1.1.1.1 when it found no
    system resolver, a resolver nobody chose; on Windows, which keeps its resolvers in the
    registry and has no resolv.conf, that was every run. Now the registry is read there, and a
    machine with no resolver at all gets "not observed" lines that point at --resolver.
    """
    return next((server for server in _nameservers() if _is_ipv4(server)), None)


def _nameservers() -> list[str]:
    """This machine's nameservers, in the order it uses them."""
    return nameservers_for(sys.platform)


def nameservers_for(platform: str, registry: Registry | None = None, resolv_conf: str = RESOLV_CONF) -> list[str]:
    """The nameservers a system on `platform` (a sys.platform value) uses: from the registry
    on Windows, from resolv.conf on every other system."""
    if platform == "win32":
        return registry_nameservers(registry if registry is not None else _WindowsRegistry())
    return resolv_conf_nameservers(resolv_conf)


def _is_ipv4(server: str) -> bool:
    try:
        return ipaddress.ip_address(server).version == 4
    except ValueError:
        return False


def resolv_conf_nameservers(path: str) -> list[str]:
    """The `nameserver` lines of a resolv.conf; none when there is no such file."""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return [parts[1] for parts in (line.split() for line in handle)
                    if len(parts) > 1 and parts[0] == "nameserver"]
    except OSError:
        return []


class Registry(Protocol):
    """What is read from the Windows registry, under HKEY_LOCAL_MACHINE."""

    def value(self, path: str, name: str) -> Any: ...    # None when the key or value is absent
    def subkeys(self, path: str) -> list[str]: ...


def registry_nameservers(registry: Registry) -> list[str]:
    """The nameservers Windows uses, read as dnspython reads them: the TCP/IP parameters first,
    then each network interface whose adapter is enabled. In each place a NameServer set by
    hand comes before the DhcpNameServer the network gave.
    """
    servers = _registry_servers(registry, TCPIP_PARAMETERS)
    interfaces = TCPIP_PARAMETERS + r"\Interfaces"
    for guid in registry.subkeys(interfaces):
        if _adapter_enabled(registry, guid):
            servers += _registry_servers(registry, rf"{interfaces}\{guid}")
    return list(dict.fromkeys(servers))


def _registry_servers(registry: Registry, path: str) -> list[str]:
    for name in ("NameServer", "DhcpNameServer"):
        value = registry.value(path, name)
        if isinstance(value, str) and value.strip():
            return value.replace(",", " ").split()
    return []


def _adapter_enabled(registry: Registry, guid: str) -> bool:
    """Whether the network adapter behind an interface is enabled. An interface whose adapter
    cannot be found is left out, as dnspython leaves it out: its settings may be stale."""
    device = registry.value(rf"{NETWORK_ADAPTERS}\{guid}\Connection", "PnpInstanceID")
    if not isinstance(device, str):
        return False
    flags = registry.value(rf"{DEVICES}\{device}", "ConfigFlags")
    return isinstance(flags, int) and not flags & CONFIGFLAG_DISABLED


class _WindowsRegistry:
    """HKEY_LOCAL_MACHINE, read only. winreg is in Python's standard library on Windows only."""

    def __init__(self) -> None:
        self._winreg = importlib.import_module("winreg")

    def value(self, path: str, name: str) -> Any:
        try:
            with self._winreg.OpenKey(self._winreg.HKEY_LOCAL_MACHINE, path) as key:
                return self._winreg.QueryValueEx(key, name)[0]
        except OSError:
            return None

    def subkeys(self, path: str) -> list[str]:
        names: list[str] = []
        try:
            with self._winreg.OpenKey(self._winreg.HKEY_LOCAL_MACHINE, path) as key:
                while True:
                    names.append(self._winreg.EnumKey(key, len(names)))
        except OSError:
            # EnumKey raises OSError when there are no more keys, and OpenKey when there is none.
            return names


def resolver_address(value: str | None) -> str | None:
    """The resolver named with --resolver, as an IP address; None when none was named.
    Anything that is not an address stops the run: a name would need a resolver to find it."""
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError(f"--resolver takes an IP address, such as 1.1.1.1, not {value!r}") from None
