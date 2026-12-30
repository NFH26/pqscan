"""Async native TLS supported-group probe.

The probe exists because OpenSSL's negotiated default group cannot establish support for
pure ML-KEM groups that are not in its default offer list. The codepoints come from
rules/common.yaml; see the comments there for registry verification notes.

Unlike ssh_probe, ike_probe and domain_probe, this module is not a per-host probe and does
not return an Observation. It is a lower-level primitive: one question about one group or
one cipher suite, answered by one handshake. NativeTLSCollector calls it many times per host
and aggregates the answers into the HostObservation the rest of the tool works on, which is
why the results here are frozen dataclasses carrying a status rather than a mutable record
with an error list.
"""
from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import os
import struct
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field

from pqc_scan import profile
from pqc_scan.netutil import close_all, close_quietly, peer_address


@dataclass(frozen=True)
class ProbeResult:
    group: str | None
    status: str
    reason: str | None = None
    # The prime a DHE server sent, for a profile that asks whether it is a safe one.
    dh_prime: int | None = field(default=None, repr=False)
    # The generator sent with it. None when the message ended before it.
    dh_generator: int | None = field(default=None, repr=False)


# The Brainpool curves of TLS 1.2 (RFC 7027). A server whose certificate is on one of them refuses
# every client that does not list it, so they stand behind the other groups wherever a refusal
# would be read as an answer about something else. Not a list of groups that are asked about.
BRAINPOOL_CURVES = {0x001A: "brainpoolP256r1", 0x001B: "brainpoolP384r1", 0x001C: "brainpoolP512r1"}

# The ECDSA suites every OpenSSL offers, which tls12_fallback_suites leaves out for that reason. A
# server with a Brainpool certificate refuses OpenSSL's hello for the curve, so they are needed.
ECDSA_SUITES = {
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384", 0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256",
    0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305", 0xC0AD: "ECDHE-ECDSA-AES256-CCM", 0xC0AC: "ECDHE-ECDSA-AES128-CCM",
    0xC024: "ECDHE-ECDSA-AES256-SHA384", 0xC023: "ECDHE-ECDSA-AES128-SHA256",
}


# What the hello that reads the TLS 1.2 curve offers: the ECDHE suites a normal client
# may have. It offered the first four only, and a server on AES-256-GCM alone refused them all.
ECDHE_SUITES = [
    0xC02F, 0xC02B, 0xC013, 0xC014,
    0xC030, 0xC02C, 0xCCA8, 0xCCA9,             # AES-256-GCM, ChaCha20-Poly1305
    0xC0AD, 0xC0AC, 0xC0AF, 0xC0AE,             # CCM and CCM_8, ECDSA only
    0xC028, 0xC024, 0xC027, 0xC023,             # CBC with SHA-384 and SHA-256
    0xC00A, 0xC009,                             # CBC with SHA-1, ECDSA
]


def with_brainpool(codes: list[int]) -> list[int]:
    return [*codes, *(code for code in BRAINPOOL_CURVES if code not in codes)]


ENCRYPT_THEN_MAC = 22  # the extension number, RFC 7366


@dataclass(frozen=True)
class ExtensionResult:
    """Whether a server took an extension that was offered to it. `accepted` is None when
    the question could not be put: the reason says why."""

    accepted: bool | None
    status: str
    reason: str | None = None


WARNING_ALERT, FATAL_ALERT = 1, 2
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
Prelude = Callable[[asyncio.StreamReader, asyncio.StreamWriter, str], Awaitable[None]]


def tls_groups() -> dict[str, int]:
    """Every TLS group the probe can name, with its codepoint. A wire fact, not a position."""
    return profile.tls_group_codepoints()


def default_client_groups() -> list[str]:
    return profile.default_client_groups()


def _client_hello_group_codes(
    profile_groups: list[str] | None,
    version: str,
    *,
    include_defaults: bool = True,
) -> list[int]:
    groups = tls_groups()
    if profile_groups is None:
        names = default_client_groups() if include_defaults else list(groups)
    elif include_defaults:
        names = list(default_client_groups())
        version_specific = profile.common().get("tls_group_protocols") or {}
        names.extend(
            name for name in profile_groups
            if name in version_specific and name not in names
        )
    else:
        names = list(profile_groups)
    names = profile.tls_group_names_for_version(names, version)
    return [groups[name] for name in names if name in groups]


def deep_groups() -> list[int]:
    """Every classical TLS 1.2 group common.yaml has a codepoint for, in its order: what
    --deep offers. The post-quantum groups are TLS 1.3 key shares and mean nothing here."""
    groups = tls_groups()
    names = profile.tls_group_names_for_version(list(groups), "TLSv1.2")
    return [groups[name] for name in names if not profile.is_post_quantum(name)]


def tls12_dhe_suites() -> list[int]:
    return profile.tls12_dhe_suites()


def measured_dhe_name(bits: int) -> str:
    return profile.measured_dhe_name(bits)


# Byte length of the CLIENT key_share we send for each group.
#
# Sending a key share matters: with an empty key_share the server answers with whatever IT
# prefers from our list, which measures server preference rather than what a real client gets.
# ato.gov.au returned secp256r1 that way while every real client negotiates x25519.
#
# The shares are those a post-quantum client sends, OpenSSL 3.5 and the browsers alike: the hybrid
# X25519MLKEM768 and X25519. A server may take a group it has a share for before one it likes
# better, as OpenSSL does with a plain list of groups, so a hybrid that was listed without a share
# read as X25519 where such a client gets the hybrid. A server that wants another group of the
# list names it in a HelloRetryRequest. Either way we learn the group a real client would get, and
# we never complete the handshake.
#
# The hybrid's share makes the hello larger than one packet, which some servers and middleboxes
# cannot take. A hello with no valid answer is therefore followed by one with X25519 alone, both
# inside the time of one probe.
CLIENT_KEY_SHARE_SIZES = {
    "X25519MLKEM768": 1184 + 32,
    "x25519": 32,
}
_X25519MLKEM768 = 0x11EC


def _key_share(code: int, size: int) -> bytes:
    """The bytes of a key share. Any 32 are an X25519 key. An ML-KEM key has a form that servers
    check (FIPS 203, 7.2): 768 numbers below 3329 of 12 bits each, then 32 bytes. No one has the
    private half of these, and no one needs it: the handshake stops at the server's choice."""
    if code != _X25519MLKEM768:
        return os.urandom(size)
    drawn = os.urandom(4 * 768)
    numbers = [int.from_bytes(drawn[at:at + 4], "big") % 3329 for at in range(0, len(drawn), 4)]
    packed = b"".join((low | high << 12).to_bytes(3, "little") for low, high in zip(numbers[::2], numbers[1::2], strict=True))
    return packed + os.urandom(32) + os.urandom(32)


def _extension(extension_type: int, body: bytes) -> bytes:
    return struct.pack(">HH", extension_type, len(body)) + body


def _client_hello(
    host: str,
    codes: list[int],
    tls13: bool = True,
    key_shares: list[tuple[int, int]] | None = None,
    suites: list[int] | None = None,
    encrypt_then_mac: bool = False,
    signature_schemes: list[int] | None = None,
) -> bytes:
    server_name = host.encode("idna")
    signature_algorithms = signature_schemes or (TLS13_SIGNATURE_SCHEMES if tls13 else TLS12_SIGNATURE_SCHEMES)
    signature_bytes = b"".join(struct.pack(">H", code) for code in signature_algorithms)
    extensions = [
        _extension(0, struct.pack(">HBH", len(server_name) + 3, 0, len(server_name)) + server_name),
        _extension(10, struct.pack(">H", 2 * len(codes)) + b"".join(struct.pack(">H", code) for code in codes)),
        _extension(13, struct.pack(">H", len(signature_bytes)) + signature_bytes),
    ]
    if encrypt_then_mac:
        # RFC 7366: an empty extension. A server that takes it echoes it in its hello.
        extensions.append(_extension(ENCRYPT_THEN_MAC, b""))
    if tls13:
        shares = b"".join(
            struct.pack(">HH", code, size) + _key_share(code, size)
            for code, size in (key_shares or [])
        )
        extensions.extend(
            (
                _extension(43, bytes([2]) + struct.pack(">H", 0x0304)),
                _extension(51, struct.pack(">H", len(shares)) + shares),
            )
        )
    extensions_blob = b"".join(extensions)
    offered = suites or ([0x1301, 0x1302, 0x1303] if tls13 else ECDHE_SUITES)
    body = (
        struct.pack(">H", 0x0303) + os.urandom(32) + bytes([32]) + os.urandom(32)
        + struct.pack(">H", 2 * len(offered)) + b"".join(struct.pack(">H", code) for code in offered)
        + bytes([1, 0]) + struct.pack(">H", len(extensions_blob)) + extensions_blob
    )
    handshake = bytes([1]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16]) + struct.pack(">HH", 0x0301, len(handshake)) + handshake


async def _read_record(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    header = await reader.readexactly(5)
    record_type = header[0]
    length = struct.unpack(">H", header[3:5])[0]
    payload = await reader.readexactly(length)
    return record_type, payload


def _selected_group(payload: bytes) -> tuple[int | None, bool]:
    if len(payload) < 4 or payload[0] != 2:
        raise ValueError("malformed_server_hello")
    body = payload[4:]
    if len(body) < 38:
        raise ValueError("truncated_server_hello")
    is_hrr = body[2:34] == HRR_RANDOM
    session_length = body[34]
    # 35 bytes of fixed ServerHello header, then the variable session_id, then the 2-byte
    # cipher suite and the 1-byte compression method.
    # 35 bytes of fixed ServerHello header, then the variable session_id, then the 2-byte
    # cipher suite and the 1-byte compression method, to reach the extensions.
    position = 35 + session_length + 3
    if position + 2 > len(body):
        raise ValueError("truncated_server_hello_extensions")
    extensions_length = struct.unpack(">H", body[position:position + 2])[0]
    position += 2
    end = min(len(body), position + extensions_length)
    while position + 4 <= end:
        extension_type, extension_length = struct.unpack(">HH", body[position:position + 4])
        position += 4
        if position + extension_length > end:
            raise ValueError("truncated_extension")
        if extension_type == 51:
            if extension_length < 2:
                raise ValueError("malformed_key_share")
            return struct.unpack(">H", body[position:position + 2])[0], is_hrr
        position += extension_length
    return None, is_hrr


def _tls12_named_curve(payload: bytes) -> int | None:
    position = 0
    while position + 4 <= len(payload):
        message_type = payload[position]
        length = int.from_bytes(payload[position + 1:position + 4], "big")
        body = payload[position + 4:position + 4 + length]
        if len(body) < length:
            raise ValueError("truncated_tls12_handshake")
        if message_type == 12 and len(body) >= 3 and body[0] == 3:
            return int.from_bytes(body[1:3], "big")
        position += 4 + length
    return None


async def probe_group(
    host: str,
    port: int,
    group: str,
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
    opened: list[asyncio.StreamWriter] | None = None,
) -> ProbeResult:
    """Does the server take this TLS 1.3 group, offered alone? With `opened`, the connection is
    put there and the caller closes it."""
    groups = tls_groups()
    if group not in groups:
        return ProbeResult(None, "not_testable", "unknown_group")
    if group not in profile.tls_group_names_for_version([group], "TLSv1.3"):
        return ProbeResult(group, "not_testable", "group_not_defined_for_tls13")
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(host, port)
            if opened is not None:
                opened.append(writer)
            if protocol and protocol.startswith("starttls:") and starttls_prelude:
                await starttls_prelude(reader, writer, protocol or "")
            writer.write(_client_hello(host, [groups[group]]))
            await writer.drain()
            record_type, payload = await _read_record(reader)
            if record_type == 0x15:
                if len(payload) != 2 or payload[0] not in (WARNING_ALERT, FATAL_ALERT):
                    return ProbeResult(None, "not_testable", "malformed_alert")
                return ProbeResult(group, "not_supported", "tls_alert")
            if record_type != 0x16:
                return ProbeResult(None, "not_testable", "unexpected_record")
            if len(payload) < 4 + int.from_bytes(payload[1:4], "big"):
                # Part of a hello is not an answer, even where the part names a group.
                return ProbeResult(None, "not_testable", "truncated_server_hello")
            selected, _ = _selected_group(payload)
            if selected is None:
                return ProbeResult(None, "not_supported", "no_key_share")
            return ProbeResult(group, "supported" if selected == groups[group] else "not_supported", f"selected_{selected}")
    except TimeoutError:
        return ProbeResult(None, "not_testable", "timeout")
    except (asyncio.IncompleteReadError, ValueError, struct.error) as error:
        return ProbeResult(None, "not_testable", str(error))
    except OSError as error:
        return ProbeResult(None, "not_testable", f"connection:{error}")
    finally:
        if opened is None:
            await close_quietly(writer)


async def _probe_tls12(
    host: str,
    port: int,
    profile_groups: list[str] | None,
    timeout: float,
    protocol: str | None,
    starttls_prelude: Prelude | None,
    opened: list[asyncio.StreamWriter] | None = None,
) -> ProbeResult:
    """The curve the server picks on TLS 1.2. `opened` is as for probe_group."""
    groups = tls_groups()
    group_codes = _client_hello_group_codes(profile_groups, "TLSv1.2", include_defaults=False)
    offered = {
        name: code for name, code in groups.items()
        if code in group_codes
    }
    reader, writer = await asyncio.open_connection(host, port)
    if opened is not None:
        opened.append(writer)
    try:
        if protocol and protocol.startswith("starttls:") and starttls_prelude:
            await starttls_prelude(reader, writer, protocol)
        writer.write(_client_hello(host, group_codes, tls13=False))
        await writer.drain()
        reverse = {code: name for name, code in offered.items()}
        for _ in range(8):
            record_type, payload = await _read_record(reader)
            if record_type == 0x15:
                return ProbeResult(None, "not_supported", "tls12_alert")
            if record_type != 0x16:
                return ProbeResult(None, "not_testable", "tls12_unexpected_record")
            curve = _tls12_named_curve(payload)
            if curve is not None:
                return ProbeResult(reverse.get(curve), "supported", "tls12_server_key_exchange")
        return ProbeResult(None, "not_supported", "tls12_no_named_curve")
    finally:
        if opened is None:
            await close_quietly(writer)


# A server's first flight is a few handshake messages. The Certificate message is the big
# one, and a long chain can spread over several records. These limits are far above any real
# flight and stop a hostile server feeding the reader for ever.
MAX_FLIGHT_RECORDS = 64
MAX_FLIGHT_BYTES = 256 * 1024


async def _handshake_messages(
    reader: asyncio.StreamReader, skip_warnings: bool = False,
) -> AsyncIterator[tuple[int, bytes]]:
    """Each whole handshake message of the server's flight, as (type, body).

    A handshake message can start in one record and end in another, so the records are
    joined before they are read. Stops at an alert, or with `skip_warnings` at one that ends
    the handshake: a server may warn that it does not know a name and then go on. Raises
    ValueError on anything that is not a handshake.
    """
    pending = b""
    total = 0
    for _ in range(MAX_FLIGHT_RECORDS):
        record_type, payload = await _read_record(reader)
        if record_type == 0x15:
            if skip_warnings and len(payload) == 2 and payload[0] == WARNING_ALERT and payload[1] != 0:
                continue
            return
        if record_type != 0x16:
            raise ValueError("tls12_unexpected_record")
        total += len(payload)
        if total > MAX_FLIGHT_BYTES:
            raise ValueError("tls12_flight_too_large")
        pending += payload
        while len(pending) >= 4:
            length = int.from_bytes(pending[1:4], "big")
            if len(pending) < 4 + length:
                break
            yield pending[0], pending[4:4 + length]
            pending = pending[4 + length:]
    raise ValueError("tls12_flight_too_long")


def _dh_prime(server_key_exchange: bytes) -> int:
    """The prime in a DHE ServerKeyExchange: a two-byte length, then dh_p."""
    if len(server_key_exchange) < 2:
        raise ValueError("truncated_server_key_exchange")
    length = int.from_bytes(server_key_exchange[0:2], "big")
    prime = server_key_exchange[2:2 + length]
    if length == 0 or len(prime) < length:
        raise ValueError("truncated_dh_prime")
    number = int.from_bytes(prime, "big")
    if number == 0:
        raise ValueError("empty_dh_prime")
    return number


def _dh_generator(server_key_exchange: bytes) -> int | None:
    """dh_g, which follows the prime behind its own two-byte length. None when it is cut short."""
    position = 2 + int.from_bytes(server_key_exchange[0:2], "big")
    length = int.from_bytes(server_key_exchange[position:position + 2], "big")
    generator = server_key_exchange[position + 2:position + 2 + length]
    return int.from_bytes(generator, "big") if length and len(generator) == length else None


def _dh_modulus_bits(server_key_exchange: bytes) -> int:
    """The size of the prime in a DHE ServerKeyExchange."""
    return _dh_prime(server_key_exchange).bit_length()


def _tls12_server_key_exchange_signature(body: bytes, kind: str) -> int:
    """Read the selected SignatureScheme from a signed TLS 1.2 ServerKeyExchange."""
    position = 0
    if kind == "ecdhe":
        if len(body) < 4 or body[0] != 3:
            raise ValueError("malformed_ecdhe_server_key_exchange")
        point_length = body[3]
        position = 4 + point_length
        if point_length == 0 or position > len(body):
            raise ValueError("truncated_ecdhe_server_key_exchange")
    elif kind == "dhe":
        for _ in range(3):
            if position + 2 > len(body):
                raise ValueError("truncated_dhe_server_key_exchange")
            length = int.from_bytes(body[position:position + 2], "big")
            position += 2
            if length == 0 or position + length > len(body):
                raise ValueError("truncated_dhe_server_key_exchange")
            position += length
    else:
        raise ValueError("tls12_server_key_exchange_has_no_signature")

    if position + 4 > len(body):
        raise ValueError("truncated_tls12_signature")
    scheme = int.from_bytes(body[position:position + 2], "big")
    signature_length = int.from_bytes(body[position + 2:position + 4], "big")
    if signature_length == 0 or position + 4 + signature_length != len(body):
        raise ValueError("malformed_tls12_signature")
    return scheme


@dataclass(frozen=True)
class FlightResult:
    """What a server's first TLS 1.2 flight said, read without finishing the handshake."""

    status: str
    reason: str | None = None
    version: str | None = None
    suite: int | None = None
    certificates: tuple[bytes, ...] = ()
    signature_scheme: int | None = None
    signature_scheme_status: str | None = None
    signature_scheme_reason: str | None = None
    # The IP address that answered.
    peer: str | None = field(default=None, compare=False)
    # The curve of an ECDHE key exchange.
    curve: int | None = None


def _certificate_chain(body: bytes) -> tuple[bytes, ...]:
    """The DER certificates in a TLS 1.2 Certificate message, leaf first.

    A three-byte length of the whole list, then each certificate behind its own three-byte
    length. Anything that does not add up is an error, never a shorter chain.
    """
    if len(body) < 3:
        raise ValueError("truncated_certificate_message")
    total = int.from_bytes(body[0:3], "big")
    data = body[3:3 + total]
    if len(data) < total:
        raise ValueError("truncated_certificate_list")
    chain: list[bytes] = []
    position = 0
    while position < len(data):
        if position + 3 > len(data):
            raise ValueError("truncated_certificate_entry")
        length = int.from_bytes(data[position:position + 3], "big")
        certificate = data[position + 3:position + 3 + length]
        if length == 0 or len(certificate) < length:
            raise ValueError("truncated_certificate")
        chain.append(certificate)
        position += 3 + length
    return tuple(chain)


def _suite_exchange(suite: int) -> tuple[str, str | None] | None:
    return profile.suite_key_exchange(profile.tls12_fallback_suites().get(suite) or ECDSA_SUITES.get(suite), "TLSv1.2")


async def probe_tls12_flight(
    host: str,
    port: int,
    suites: list[int],
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
    collect_signature: bool = False,
    signature_kind: str | None = None,
    profile_groups: list[str] | None = None,
    brainpool: bool = False,
) -> FlightResult:
    """Offer the given TLS 1.2 suites and read the server's answer: version, suite and
    certificate chain.

    Whether a handshake completes through the ssl module depends on the cipher list that
    Python build offers. This asks the same question with a ClientHello built here, so the
    answer does not. The handshake is never finished: the server's first flight carries
    everything read. `brainpool` offers those curves too, behind the profile's groups.
    """
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(host, port)
            if protocol and protocol.startswith("starttls:") and starttls_prelude:
                await starttls_prelude(reader, writer, protocol)
            offered_groups = _client_hello_group_codes(profile_groups, "TLSv1.2")
            writer.write(_client_hello(
                host, with_brainpool(offered_groups) if brainpool else offered_groups, tls13=False, suites=suites,
                signature_schemes=profile.tls12_signature_scheme_offer() if collect_signature else None,
            ))
            await writer.drain()
            version: str | None = None
            suite: int | None = None
            curve: int | None = None
            chain: tuple[bytes, ...] = ()
            signature_scheme: int | None = None
            signature_scheme_status: str | None = None
            signature_scheme_reason: str | None = None
            async for message_type, body in _handshake_messages(reader):
                if message_type == 2:
                    number, suite = _server_hello_choice(bytes([2]) + len(body).to_bytes(3, "big") + body)
                    version = TLS_VERSION_NAMES.get(number, f"0x{number:04x}")
                    if suite not in suites:
                        return FlightResult("not_testable", "tls12_suite_not_offered")
                elif message_type == 11:
                    if suite is None:
                        raise ValueError("tls12_certificate_before_hello")
                    chain = _certificate_chain(body)
                elif message_type == 12:
                    if suite is None:
                        raise ValueError("tls12_server_key_exchange_before_hello")
                    exchange = _suite_exchange(suite)
                    if exchange and exchange[0] == "ecdhe" and len(body) >= 3 and body[0] == 3:
                        curve = int.from_bytes(body[1:3], "big")
                    if not collect_signature:
                        continue
                    kind = signature_kind or (exchange[0] if exchange else None)
                    if kind in ("ecdhe", "dhe"):
                        signature_scheme = _tls12_server_key_exchange_signature(body, kind)
                        signature_scheme_status = "observed"
                    else:
                        signature_scheme_status = "not_applicable"
                        signature_scheme_reason = "the selected suite has no signed ServerKeyExchange"
                elif message_type == 14:
                    break
            if suite is None:
                return FlightResult("not_supported", "tls12_alert")
            if collect_signature and signature_scheme_status is None:
                exchange = _suite_exchange(suite)
                kind = signature_kind or (exchange[0] if exchange else None)
                if kind in ("ecdhe", "dhe"):
                    signature_scheme_status = "not_observed"
                    signature_scheme_reason = "the server sent no ServerKeyExchange"
                else:
                    signature_scheme_status = "not_applicable"
                    signature_scheme_reason = "the selected suite has no signed ServerKeyExchange"
            return FlightResult(
                "supported", "tls12_server_flight", version, suite, chain,
                signature_scheme, signature_scheme_status, signature_scheme_reason, peer_address(writer), curve,
            )
    except TimeoutError:
        return FlightResult("not_testable", "timeout")
    except (asyncio.IncompleteReadError, ValueError, struct.error) as error:
        return FlightResult("not_testable", str(error) or type(error).__name__)
    except OSError as error:
        return FlightResult("not_testable", f"connection:{error}")
    finally:
        await close_quietly(writer)


async def probe_dhe_modulus(
    host: str,
    port: int,
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
    profile_groups: list[str] | None = None,
    group_codes: list[int] | None = None,
) -> ProbeResult:
    """Measure the DH modulus of a server that negotiated finite-field DHE below TLS 1.3.

    `group_codes`, when given, are the groups offered instead of the profile's. A server that
    knows RFC 7919 picks DHE only with a group the client offers (section 4), so --deep offers
    every ffdhe group, and a server on ffdhe4096 or larger is read rather than refused.

    In TLS 1.2 a DHE server sends its own prime in ServerKeyExchange. Nothing names the
    group, and Python's ssl module does not show the prime, so a DHE server used to come
    back with no key exchange at all and was reported as not measured. This offers DHE
    suites only, reads the prime, and stops: the handshake is never finished.

    The result's group is "dhe-<bits>". A profile judges it by size.
    """
    suites = tls12_dhe_suites()
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(host, port)
            if protocol and protocol.startswith("starttls:") and starttls_prelude:
                await starttls_prelude(reader, writer, protocol)
            offered_groups = (
                list(group_codes) if group_codes is not None
                else _client_hello_group_codes(profile_groups, "TLSv1.2")
            )
            writer.write(_client_hello(host, offered_groups, tls13=False, suites=suites))
            await writer.drain()
            chosen: int | None = None
            async for message_type, body in _handshake_messages(reader):
                if message_type == 2:
                    _, chosen = _server_hello_choice(bytes([2]) + len(body).to_bytes(3, "big") + body)
                    if chosen not in suites:
                        return ProbeResult(None, "not_testable", "tls12_suite_not_offered")
                elif message_type == 12:
                    if chosen is None:
                        raise ValueError("tls12_key_exchange_before_hello")
                    prime = _dh_prime(body)
                    return ProbeResult(
                        measured_dhe_name(prime.bit_length()), "supported", "tls12_server_key_exchange",
                        dh_prime=prime, dh_generator=_dh_generator(body),
                    )
                elif message_type == 14:
                    break
            if chosen is None:
                return ProbeResult(None, "not_supported", "tls12_alert")
            return ProbeResult(None, "not_testable", "tls12_no_server_key_exchange")
    except TimeoutError:
        return ProbeResult(None, "not_testable", "timeout")
    except (asyncio.IncompleteReadError, ValueError, struct.error) as error:
        return ProbeResult(None, "not_testable", str(error) or type(error).__name__)
    except OSError as error:
        return ProbeResult(None, "not_testable", f"connection:{error}")
    finally:
        await close_quietly(writer)


async def _first_message(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    """The server's first record, with the records after it where its message goes on in them."""
    record_type, payload = await _read_record(reader)
    for _ in range(MAX_FLIGHT_RECORDS):
        if record_type != 0x16 or (len(payload) >= 4 and len(payload) >= 4 + int.from_bytes(payload[1:4], "big")):
            return record_type, payload
        if len(payload) > MAX_FLIGHT_BYTES:
            break
        more_type, more = await _read_record(reader)
        if more_type != 0x16:
            break
        payload += more
    raise ValueError("truncated_server_hello")


async def probe_negotiated(
    host: str,
    port: int,
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
    profile_groups: list[str] | None = None,
    chose_tls12: bool = False,
    also_offer: list[str] | None = None,
) -> ProbeResult:
    """The group a post-quantum client gets from this server: by the key shares such a client
    sends, and where that hello has no valid answer, by one with a share for X25519 alone.

    Both share one `timeout`. After half of it without an answer the small hello is sent on a
    connection of its own while the large one stays open, so a server that is only slow still has
    the whole time to answer the first. With a timeout for each, a server that went silent used up
    its host's budget here, and the whole row was lost.

    `chose_tls12` says that the server took TLS 1.2 from a client that offered TLS 1.3. Then the
    large hello is left out: it has nothing to find, and its time is needed for TLS 1.2.

    `also_offer` names groups to put after all the others, with no key share. A server that picks
    one of them does it by its own preference: neither the client's order nor a share favours it.
    """
    groups = tls_groups()
    default_groups = default_client_groups()
    offered = _client_hello_group_codes(profile_groups, "TLSv1.3")
    offered += [groups[name] for name in also_offer or [] if name in groups and groups[name] not in offered]
    shares = [
        (groups[name], size) for name, size in CLIENT_KEY_SHARE_SIZES.items()
        if name in default_groups and groups.get(name) in offered
    ]
    small = [share for share in shares if share[0] != _X25519MLKEM768]
    # Each answer as it is read, before its connection is closed: the time can end during the close.
    heard: list[ProbeResult] = []

    async def ask_tls12() -> ProbeResult:
        opened: list[asyncio.StreamWriter] = []
        try:
            heard.append(await _probe_tls12(host, port, profile_groups, timeout, protocol, starttls_prelude, opened))
            return heard[-1]
        finally:
            await close_all(opened)

    async def ask(sent: list[tuple[int, int]], last: bool) -> ProbeResult:
        """What the server chose. An alert leads to TLS 1.2 only from the `last` hello: which alert
        a server gives a hello it cannot take is its own affair, so the small one is asked first."""
        reader, writer = await asyncio.open_connection(host, port)
        try:
            if protocol and protocol.startswith("starttls:") and starttls_prelude:
                await starttls_prelude(reader, writer, protocol or "")
            writer.write(_client_hello(host, offered, key_shares=sent))
            await writer.drain()
            record_type, payload = await _first_message(reader)
            if record_type == 0x15:
                if not last:
                    raise ValueError("alert")
                await close_quietly(writer)
                return await ask_tls12()
            if record_type != 0x16:
                raise ValueError("unexpected_record")
            selected, retry = _selected_group(payload)
            if selected is None:
                await close_quietly(writer)
                return await ask_tls12()
            # A hello can only take a share that was sent, and a retry only ask for one that was
            # not (RFC 8446, 4.1.4 and 4.2.8). Anything else is no choice of a group.
            if selected not in offered or (selected in [code for code, _ in sent]) == retry:
                raise ValueError("group_not_offered")
            heard.append(ProbeResult({code: name for name, code in groups.items()}.get(selected), "supported", "server_hello"))
            return heard[-1]
        finally:
            await close_quietly(writer)

    async def read(sent: list[tuple[int, int]], last: bool) -> ProbeResult:
        try:
            return await ask(sent, last)
        except TimeoutError:
            return ProbeResult(None, "not_testable", "timeout")
        except (asyncio.IncompleteReadError, ValueError, struct.error) as error:
            return ProbeResult(None, "not_testable", str(error))
        except OSError as error:
            return ProbeResult(None, "not_testable", f"connection:{error}")

    asked: list[asyncio.Task[ProbeResult]] = []
    try:
        async with asyncio.timeout(timeout):
            if small != shares and not chose_tls12:
                asked.append(asyncio.create_task(read(shares, False)))
                await asyncio.wait(asked, timeout=timeout / 2)
                if asked[0].done() and asked[0].result().status != "not_testable":
                    return asked[0].result()
            asked.append(asyncio.create_task(read(small, True)))
            result = ProbeResult(None, "not_testable", "timeout")
            for answered in asyncio.as_completed(asked):
                result = await answered
                if result.status != "not_testable":
                    break
            return result
    except TimeoutError:
        late = ProbeResult(None, "not_testable", "timeout")
        return next((result for result in heard if result.status != "not_testable"), late)
    finally:
        for task in asked:
            task.cancel()
        await asyncio.gather(*asked, return_exceptions=True)


# All the group probes of one host together may take this many probe timeouts: 20 seconds at
# the default of 10. A server that stalls on every one used to take most of the host's budget.
GROUP_PROBES_TIMEOUTS = 2

# The single-suite offers of --deep, and the encrypt-then-MAC questions for the CBC suites they
# find, may take this many probe timeouts together: 30 seconds at the default of 10, inside the
# host's budget of 60. A server that stalls on every offer used to take the whole budget and
# lose the host. And after this many offers in a row with no answer, the rest are not asked:
# they are reported as unanswered, which is "not observed", never refused.
SUITE_PROBES_TIMEOUTS = 3
SILENT_OFFERS_LIMIT = 3


async def enumerate_groups(
    host: str,
    port: int,
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
    groups: list[str] | None = None,
) -> list[ProbeResult]:
    """Ask the server about each group in turn.

    `groups` is the list to try, normally the groups the rule profile has a position on. With
    none given every known group is tried. A group whose probe is not done when the time for
    all of them is up comes back like one that timed out.
    """
    semaphore = asyncio.Semaphore(4)
    done: dict[str, ProbeResult] = {}

    async def bounded_probe(group: str) -> None:
        opened: list[asyncio.StreamWriter] = []
        async with semaphore:
            try:
                result = await probe_group(host, port, group, timeout, protocol, starttls_prelude, opened)
                # A probe that failed names no group of its own. Which group was asked is known here,
                # and the caller needs it to say which probes got no answer. Kept before the close,
                # because the time for all of them can end during it.
                done[group] = result if result.group else dataclasses.replace(result, group=group)
            finally:
                await close_all(opened)

    wanted = profile.tls_group_names_for_version(
        list(tls_groups()) if groups is None else list(groups),
        "TLSv1.3",
    )
    with contextlib.suppress(TimeoutError):
        async with asyncio.timeout(GROUP_PROBES_TIMEOUTS * timeout):
            await asyncio.gather(*(bounded_probe(group) for group in wanted))
    return [done.get(group) or ProbeResult(group, "not_testable", "timeout") for group in wanted]


# Legacy cipher suites we offer in the raw fallback probe.
#
# OpenSSL 3.5 compiles 3DES, RC4, NULL and EXPORT suites out of the TLS cipher list entirely,
# so ssl.SSLContext cannot negotiate with a server that only speaks them and the host comes
# back unmeasured. A scanner that reports "unknown" for the weakest hosts on the network is
# worse than useless, so we build the ClientHello ourselves and read the server's choice out
# of the ServerHello. We never complete the handshake: the selected suite is all we need.
LEGACY_CIPHER_SUITES: dict[int, str] = {
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
    0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
}

# What --deep offers beyond the suites above, one per connection: the TLS 1.2 suites a server
# can accept beside a strong default, so a finding about an accepted suite can fire on any
# server. ECDSA-only servers take none of the RSA suites above, and a modern server often takes
# ChaCha20, DHE or CCM, which the two standards judge differently. Apart from the list above, so
# the fallback and version hellos, which offer that list, send what they always sent.
DEEP_EXTRA_SUITES: dict[int, str] = {
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
    0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    0xC0AE: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
    0xC0AF: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
    0xC09E: "TLS_DHE_RSA_WITH_AES_128_CCM",
    0xC09F: "TLS_DHE_RSA_WITH_AES_256_CCM",
    0xC0A2: "TLS_DHE_RSA_WITH_AES_128_CCM_8",
    0xC0A3: "TLS_DHE_RSA_WITH_AES_256_CCM_8",
    0xC09C: "TLS_RSA_WITH_AES_128_CCM",
    0xC09D: "TLS_RSA_WITH_AES_256_CCM",
    0xC0A0: "TLS_RSA_WITH_AES_128_CCM_8",
    0xC0A1: "TLS_RSA_WITH_AES_256_CCM_8",
}

# Everything --deep offers, in this order: the list above first, so a deadline that cuts the
# run short leaves the newer additions unasked before the weakest suites.
DEEP_CIPHER_SUITES: dict[int, str] = {**LEGACY_CIPHER_SUITES, **DEEP_EXTRA_SUITES}

# The handshake signatures --deep's hello offers: the legacy hello's, then ECDSA with P-384 and
# P-521 and RSA-PSS, so a server with such a key is not read as refusing its own suites.
_LEGACY_SIGNATURE_SCHEMES = (0x0401, 0x0501, 0x0601, 0x0403, 0x0201, 0x0202)
DEEP_SIGNATURE_SCHEMES = (
    *_LEGACY_SIGNATURE_SCHEMES, 0x0503, 0x0603,
    0x0804, 0x0805, 0x0806,             # RSA-PSS with an rsaEncryption key (rsa_pss_rsae)
    0x0809, 0x080A, 0x080B,             # RSA-PSS with an RSASSA-PSS key (rsa_pss_pss)
    0x0807, 0x0808,                     # Ed25519, Ed448
)

# What the other hellos offer. A server that has no certificate for any scheme on offer ends the
# handshake, and that alert used to read as a refusal of what was asked about. The first three
# are what these hellos offered before.
TLS12_SIGNATURE_SCHEMES = (
    0x0403, 0x0804, 0x0401,
    *(code for code in DEEP_SIGNATURE_SCHEMES if code not in (0x0403, 0x0804, 0x0401)),
)

# In TLS 1.3 the scheme names the curve too, so P-384 is a scheme of its own.
TLS13_SIGNATURE_SCHEMES = (
    *TLS12_SIGNATURE_SCHEMES,
    0x081A, 0x081B, 0x081C,             # ECDSA with Brainpool P-256, P-384 and P-512 (RFC 8734)
    0x0904, 0x0905, 0x0906,             # ML-DSA-44, ML-DSA-65, ML-DSA-87
)

# The groups the legacy hello offers. --deep offers every TLS 1.2 group common.yaml knows,
# Brainpool and x448 included (deep_groups), so a server limited to one of those is not read as
# refusing its ECDHE suites.
_LEGACY_GROUPS = (0x001D, 0x0017, 0x0018, 0x0019)

TLS_VERSION_NAMES = {0x0300: "SSLv3", 0x0301: "TLSv1", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2"}


@dataclass(frozen=True)
class LegacyResult:
    version: str | None
    cipher_suite: str | None
    status: str
    reason: str | None = None


def _legacy_client_hello(
    host: str, record_version: int = 0x0301, only: list[int] | None = None,
    signature_schemes: tuple[int, ...] = _LEGACY_SIGNATURE_SCHEMES,
    groups: tuple[int, ...] | list[int] = _LEGACY_GROUPS,
    more_extensions: bytes = b"",
) -> bytes:
    server_name = host.encode("idna")
    curves = tuple(groups)
    extensions = b"".join(
        (
            _extension(0, struct.pack(">HBH", len(server_name) + 3, 0, len(server_name)) + server_name),
            _extension(10, struct.pack(">H", 2 * len(curves)) + b"".join(struct.pack(">H", c) for c in curves)),
            _extension(11, bytes([1, 0])),
            _extension(13, struct.pack(">H", 2 * len(signature_schemes))
                       + b"".join(struct.pack(">H", scheme) for scheme in signature_schemes)),
        )
    ) + more_extensions
    codes = list(only) if only else list(LEGACY_CIPHER_SUITES)
    body = (
        struct.pack(">H", 0x0303) + os.urandom(32) + bytes([0])
        + struct.pack(">H", 2 * len(codes)) + b"".join(struct.pack(">H", c) for c in codes)
        + bytes([1, 0]) + struct.pack(">H", len(extensions)) + extensions
    )
    handshake = bytes([1]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16]) + struct.pack(">HH", record_version, len(handshake)) + handshake


def _server_hello_choice(payload: bytes) -> tuple[int, int]:
    if len(payload) < 4 or payload[0] != 2:
        raise ValueError("malformed_server_hello")
    body = payload[4:]
    if len(body) < 38:
        raise ValueError("truncated_server_hello")
    version = struct.unpack(">H", body[0:2])[0]
    session_length = body[34]
    # Same header, stopping one field earlier: the cipher suite is what this reader wants.
    position = 35 + session_length
    if position + 2 > len(body):
        raise ValueError("truncated_server_hello_cipher")
    return version, struct.unpack(">H", body[position:position + 2])[0]


def _server_hello_extensions(payload: bytes) -> set[int]:
    """The extension numbers in a ServerHello. A hello with no extension block has none."""
    if len(payload) < 4 or payload[0] != 2:
        raise ValueError("malformed_server_hello")
    body = payload[4:]
    if len(body) < 38:
        raise ValueError("truncated_server_hello")
    position = 35 + body[34] + 3          # session id, then the suite and the compression byte
    if position > len(body):
        raise ValueError("truncated_server_hello_cipher")
    if position == len(body):
        return set()
    if position + 2 > len(body):
        raise ValueError("truncated_server_hello_extensions")
    end = position + 2 + struct.unpack(">H", body[position:position + 2])[0]
    if end > len(body):
        raise ValueError("truncated_server_hello_extensions")
    position += 2
    found: set[int] = set()
    while position < end:
        if position + 4 > end:
            raise ValueError("truncated_server_hello_extension")
        number, length = struct.unpack(">HH", body[position:position + 4])
        position += 4 + length
        if position > end:
            raise ValueError("truncated_server_hello_extension")
        found.add(number)
    return found


async def probe_encrypt_then_mac(
    host: str,
    port: int,
    suite: int,
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
    profile_groups: list[str] | None = None,
) -> ExtensionResult:
    """Does the server use encrypt-then-MAC (RFC 7366) with this CBC suite?

    Python's ssl module does not say whether the extension was agreed, so the question is
    put in a ClientHello built here: TLS 1.2, this one suite, the extension offered. The
    server's hello carries the answer. The handshake is never finished.
    """
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(host, port)
            if protocol and protocol.startswith("starttls:") and starttls_prelude:
                await starttls_prelude(reader, writer, protocol)
            offered_groups = _client_hello_group_codes(profile_groups, "TLSv1.2")
            writer.write(_client_hello(
                host, with_brainpool(offered_groups), tls13=False, suites=[suite], encrypt_then_mac=True,
            ))
            await writer.drain()
            async for message_type, body in _handshake_messages(reader):
                if message_type != 2:
                    continue
                hello = bytes([2]) + len(body).to_bytes(3, "big") + body
                _, chosen = _server_hello_choice(hello)
                if chosen != suite:
                    return ExtensionResult(None, "not_testable", "another_suite_chosen")
                taken = ENCRYPT_THEN_MAC in _server_hello_extensions(hello)
                return ExtensionResult(taken, "supported" if taken else "not_supported", "server_hello")
            return ExtensionResult(None, "not_testable", "no_server_hello")
    except TimeoutError:
        return ExtensionResult(None, "not_testable", "timeout")
    except (asyncio.IncompleteReadError, ValueError, struct.error) as error:
        return ExtensionResult(None, "not_testable", str(error) or type(error).__name__)
    except OSError as error:
        return ExtensionResult(None, "not_testable", f"connection:{error}")
    finally:
        await close_quietly(writer)


async def probe_legacy_cipher(
    host: str,
    port: int,
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
) -> LegacyResult:
    """Ask the server which legacy suite it picks, bypassing the local OpenSSL policy."""
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(host, port)
            if protocol and protocol.startswith("starttls:") and starttls_prelude:
                await starttls_prelude(reader, writer, protocol or "")
            writer.write(_legacy_client_hello(host))
            await writer.drain()
            record_type, payload = await _read_record(reader)
            if record_type == 0x15:
                return LegacyResult(None, None, "not_supported", "tls_alert")
            if record_type != 0x16:
                return LegacyResult(None, None, "not_testable", "unexpected_record")
            version, suite = _server_hello_choice(payload)
            return LegacyResult(
                TLS_VERSION_NAMES.get(version, f"0x{version:04x}"),
                LEGACY_CIPHER_SUITES.get(suite, f"0x{suite:04x}"),
                "supported",
            )
    except TimeoutError:
        return LegacyResult(None, None, "not_testable", "timeout")
    except (asyncio.IncompleteReadError, ValueError, struct.error) as error:
        return LegacyResult(None, None, "not_testable", type(error).__name__)
    except OSError as error:
        return LegacyResult(None, None, "not_testable", f"connection:{getattr(error, 'strerror', None) or error}")
    finally:
        await close_quietly(writer)


async def enumerate_cipher_suites(
    host: str,
    port: int,
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
    suites: dict[int, str] | None = None,
    deadline: float | None = None,
    silent_limit: int = SILENT_OFFERS_LIMIT,
    signature_schemes: tuple[int, ...] = _LEGACY_SIGNATURE_SCHEMES,
    groups: tuple[int, ...] | list[int] = _LEGACY_GROUPS,
) -> tuple[list[str], list[str], list[str]]:
    """Return (accepted, rejected, unanswered) suite names by offering each one on its own.

    A timeout is no answer: the suite is unanswered, neither accepted nor refused. A reset or
    a close right after the hello is how some servers refuse, so it is asked once more, and
    counts as a refusal if it happens again.

    `deadline` is the most the whole run may take, in seconds, and no offer waits past it.
    After `silent_limit` offers in a row with no answer, the server is taken to have stopped
    answering. In both cases the suites not asked are unanswered: not observed, not refused.

    Reading the server's pick from one ClientHello only tells you its FAVOURITE suite. A
    server that prefers AES-GCM but still accepts 3DES looks clean under that test, and the
    3DES is exactly what an attacker downgrades to. Offering one suite at a time is the only
    way to learn what a server will ACCEPT, which is what ISM-0471 and ISM-1369 are about.

    Each offer is a separate connection, so this is the expensive path: callers should reach
    for it when a host has already shown it speaks legacy TLS.
    """
    catalogue = suites or LEGACY_CIPHER_SUITES
    accepted: list[str] = []
    rejected: list[str] = []
    unanswered: list[str] = []

    loop = asyncio.get_running_loop()
    ends = None if deadline is None else loop.time() + max(deadline, 0.0)

    def left() -> float:
        return timeout if ends is None else min(timeout, ends - loop.time())

    async def offer(code: int) -> str:
        wait = left()
        if wait <= 0:
            return "unanswered"
        writer: asyncio.StreamWriter | None = None
        try:
            async with asyncio.timeout(wait):
                reader, writer = await asyncio.open_connection(host, port)
                if protocol and protocol.startswith("starttls:") and starttls_prelude:
                    await starttls_prelude(reader, writer, protocol or "")
                writer.write(_legacy_client_hello(host, only=[code], signature_schemes=signature_schemes, groups=groups))
                await writer.drain()
                record_type, payload = await _read_record(reader)
                if record_type != 0x16:
                    return "rejected"
                _, chosen = _server_hello_choice(payload)
                return "accepted" if chosen == code else "rejected"
        # Silence is not a refusal. It used to be counted as one, and this feeds the ISM-0471
        # finding, so a suite the server accepts but whose probe was lost read as refused: a
        # clean result from no answer. Deliberately NOT a bare except: a TypeError from a
        # future edit must not be swallowed into a clean report either.
        except TimeoutError:
            return "unanswered"
        except (OSError, asyncio.IncompleteReadError):
            return "cut"
        except (asyncio.LimitOverrunError, ValueError, struct.error):
            # An answer that could not be read is still an answer, and not an acceptance.
            return "rejected"
        finally:
            await close_quietly(writer)

    # Serially, not concurrently: a burst of connections to one host reads as an attack and
    # provokes rate limiting, which would show up as false "rejected" results.
    silent = 0
    for code, name in catalogue.items():
        if silent >= silent_limit or left() <= 0:
            unanswered.append(name)
            continue
        outcome = await offer(code)
        if outcome == "cut":
            outcome = await offer(code)
            if outcome == "cut":
                outcome = "rejected"
        silent = silent + 1 if outcome == "unanswered" else 0
        {"accepted": accepted, "rejected": rejected, "unanswered": unanswered}[outcome].append(name)
    return accepted, rejected, unanswered


# --------------------------------------------------------------------------------------
# Older TLS versions a server still accepts
# --------------------------------------------------------------------------------------

# Newest first. SSLv2 is apart: its hello and its answer have another shape.
OLDER_VERSIONS: dict[str, int] = {"TLSv1.2": 0x0303, "TLSv1.1": 0x0302, "TLSv1": 0x0301, "SSLv3": 0x0300}
SSLV2 = "SSLv2"
_SSLV2_NUMBER = 0x0002

# Every cipher SSLv2 has, three bytes each: RC4, RC4 export, RC2, RC2 export, IDEA, DES, 3DES.
_SSLV2_CIPHERS = bytes.fromhex("010080 020080 030080 040080 050080 060040 0700c0")
_SSLV2_ERROR, _SSLV2_SERVER_HELLO = 0, 4
_SSLV2_HELLO_HEAD = 11                      # the fixed part of a SERVER-HELLO

# Suites offered beside the ones above, so a server is not read as refusing a version when it
# only refused the suites: ECDHE with CBC-SHA2, ChaCha20-Poly1305 and CCM, by codepoint.
_VERSION_PROBE_SUITES = (
    0xCCA9, 0xCCA8, 0xC024, 0xC028, 0xC023, 0xC027, 0xC0AD, 0xC0AC, 0xC0AF, 0xC0AE,
)


def older_versions(than: str | None, approved: list[str]) -> list[str]:
    """The versions below `than` that are not approved: the ones to ask a server about."""
    names = [*OLDER_VERSIONS, SSLV2]
    if than == "TLSv1.3":
        below = names
    elif than in OLDER_VERSIONS:
        below = names[names.index(than) + 1:]
    else:
        return []
    return [name for name in below if name not in approved]


def _version_client_hello(host: str, version: str, groups: list[int]) -> bytes:
    """A hello whose highest version is `version`. Built apart from the other hellos, so no
    probe that was here before sends anything different because of it."""
    code = OLDER_VERSIONS[version]
    suites = list(dict.fromkeys((
        *(suite for suite in LEGACY_CIPHER_SUITES if suite >= 0xC02B),
        *_VERSION_PROBE_SUITES, *tls12_dhe_suites(), *profile.tls12_fallback_suites(), *LEGACY_CIPHER_SUITES,
    )))
    body = (
        struct.pack(">H", code) + os.urandom(32) + bytes([0])
        + struct.pack(">H", 2 * len(suites)) + b"".join(struct.pack(">H", suite) for suite in suites)
        + bytes([1, 0])
    )
    if version != "SSLv3":                  # SSLv3 has no extensions
        server_name = host.encode("idna")
        extensions = (
            _extension(0, struct.pack(">HBH", len(server_name) + 3, 0, len(server_name)) + server_name)
            + _extension(10, struct.pack(">H", 2 * len(groups)) + b"".join(struct.pack(">H", item) for item in groups))
            + _extension(11, bytes([1, 0]))
        )
        if version == "TLSv1.2":
            schemes = list(dict.fromkeys((*profile.tls12_signature_scheme_offer(), *TLS12_SIGNATURE_SCHEMES)))
            extensions += _extension(
                13, struct.pack(">H", 2 * len(schemes)) + b"".join(struct.pack(">H", item) for item in schemes)
            )
        body += struct.pack(">H", len(extensions)) + extensions
    handshake = bytes([1]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16]) + struct.pack(">HH", min(code, 0x0301), len(handshake)) + handshake


async def _answered_version(reader: asyncio.StreamReader) -> int | None:
    """The version in the server's hello, or None for an alert that ends the handshake. An
    older server may send a warning first (a name it does not know) and then go on."""
    pending = b""
    for _ in range(MAX_FLIGHT_RECORDS):
        # A close before any answer is the caller's to read. One in the middle of a record is an
        # answer that cannot be read, such as plain HTTP taken for a record header.
        header = await reader.readexactly(1)
        try:
            header += await reader.readexactly(4)
            record_type, payload = header[0], await reader.readexactly(int.from_bytes(header[3:5], "big"))
        except asyncio.IncompleteReadError as error:
            raise ValueError("truncated_record") from error
        if header[1] != 3:                  # every version from SSLv3 on
            raise ValueError("unexpected_record")
        if record_type == 0x15:
            if len(payload) != 2 or payload[0] not in (WARNING_ALERT, FATAL_ALERT):
                raise ValueError("malformed_alert")
            if payload[0] == WARNING_ALERT and payload[1] != 0:
                continue
            return None
        if record_type != 0x16:
            raise ValueError("unexpected_record")
        pending += payload
        if len(pending) >= 4:
            length = int.from_bytes(pending[1:4], "big")
            if length > MAX_FLIGHT_BYTES:
                raise ValueError("server_hello_too_large")
            if len(pending) >= 4 + length:
                answered = _server_hello_choice(pending[:4 + length])[0]
                if answered not in OLDER_VERSIONS.values():
                    raise ValueError("unknown_version")
                return answered
    raise ValueError("no_server_hello")


def _sslv2_client_hello() -> bytes:
    """An SSLv2 CLIENT-HELLO: its version, every cipher, no session and a 16-byte challenge."""
    challenge = os.urandom(16)
    body = (
        bytes([1]) + struct.pack(">HHHH", _SSLV2_NUMBER, len(_SSLV2_CIPHERS), 0, len(challenge))
        + _SSLV2_CIPHERS + challenge
    )
    return struct.pack(">H", 0x8000 | len(body)) + body


def _is_sslv2_server_hello(body: bytes) -> bool:
    """Is this a whole SERVER-HELLO for SSLv2? Its three lengths must fill the record exactly,
    so random bytes and another protocol's answer are never taken for one."""
    if len(body) < _SSLV2_HELLO_HEAD or body[0] != _SSLV2_SERVER_HELLO:
        return False
    version, certificate, ciphers, connection = struct.unpack(">HHHH", body[3:_SSLV2_HELLO_HEAD])
    return (
        version == _SSLV2_NUMBER and ciphers % 3 == 0
        and len(body) == _SSLV2_HELLO_HEAD + certificate + ciphers + connection
    )


async def _answered_sslv2(reader: asyncio.StreamReader) -> int | None:
    """SSLv2's number when the server answers with its SERVER-HELLO, None for a refusal: an
    SSLv2 error, or the alert of a server that knows TLS only. A hello that lists no cipher
    still shows SSLv2 switched on. One record is read, and its length field stops at 32 KiB."""
    first = await reader.readexactly(1)     # a close before any answer is the caller's to read
    try:
        if first[0] == 0x15:
            rest = await reader.readexactly(6)
            if rest[0] != 3 or rest[2:4] != b"\x00\x02" or rest[4] not in (WARNING_ALERT, FATAL_ALERT):
                raise ValueError("malformed_alert")
            return None
        if not first[0] & 0x80:
            raise ValueError("unexpected_record")
        length = (first[0] & 0x7F) << 8 | (await reader.readexactly(1))[0]
        body = await reader.readexactly(length)
    except asyncio.IncompleteReadError as error:
        raise ValueError("truncated_record") from error
    if len(body) == 3 and body[0] == _SSLV2_ERROR:
        return None
    if _is_sslv2_server_hello(body):
        return _SSLV2_NUMBER
    raise ValueError("malformed_sslv2_answer")


async def probe_tls_version(
    host: str,
    port: int,
    version: str,
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
    profile_groups: list[str] | None = None,
) -> ExtensionResult:
    """Does the server accept this TLS version from a client that offers nothing newer?

    Accepted means its hello names this version. An alert is a refusal, and so is a reset or a
    close right after the hello that happens twice. Silence, a connection that could not be
    made and an answer that cannot be read say nothing: `accepted` is None. SSLv2 is asked for
    with a hello of its own shape.
    """
    number = _SSLV2_NUMBER if version == SSLV2 else OLDER_VERSIONS[version]

    async def ask() -> ExtensionResult:
        sent = False
        writer: asyncio.StreamWriter | None = None
        try:
            async with asyncio.timeout(timeout):
                reader, writer = await asyncio.open_connection(host, port)
                if protocol and protocol.startswith("starttls:") and starttls_prelude:
                    await starttls_prelude(reader, writer, protocol)
                groups = with_brainpool(_client_hello_group_codes(profile_groups, "TLSv1.2"))
                writer.write(
                    _sslv2_client_hello() if version == SSLV2 else _version_client_hello(host, version, groups)
                )
                sent = True
                await writer.drain()
                answered = await (_answered_sslv2(reader) if version == SSLV2 else _answered_version(reader))
                if answered is None:
                    return ExtensionResult(False, "not_supported", "tls_alert")
                if answered == number:
                    return ExtensionResult(True, "supported", "server_hello")
                return ExtensionResult(False, "not_supported", f"selected_0x{answered:04x}")
        except TimeoutError:
            return ExtensionResult(None, "not_testable", "timeout")
        except (OSError, asyncio.IncompleteReadError) as error:
            return ExtensionResult(None, "not_testable", "cut" if sent else f"connection:{error}")
        except Exception as error:
            # The prelude raises its own errors when a service declines STARTTLS this time.
            # Before the hello is sent nothing was asked; after it, only a bad answer is left.
            if sent and not isinstance(error, (ValueError, struct.error)):
                raise
            return ExtensionResult(None, "not_testable", str(error) or type(error).__name__)
        finally:
            await close_quietly(writer)

    result = await ask()
    if result.reason == "cut":
        result = await ask()
        if result.reason == "cut":
            return ExtensionResult(False, "not_supported", "cut")
    return result


# --------------------------------------------------------------------------------------
# --deep: the curves a server accepts on TLS 1.2, and whether it staples an OCSP response
# --------------------------------------------------------------------------------------

async def _upgrade(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, protocol: str | None, prelude: Prelude | None,
) -> None:
    """STARTTLS, where the target needs it. The prelude has errors of its own for a service that
    declines this time. Here that is a question not put, and never the end of the host's row."""
    if not (protocol and protocol.startswith("starttls:") and prelude):
        return
    try:
        await prelude(reader, writer, protocol)
    except (TimeoutError, OSError, asyncio.IncompleteReadError):
        raise
    except Exception as error:
        raise ValueError(str(error) or type(error).__name__) from error


def _suites_by_exchange(kind: str) -> dict[str, int]:
    """Name -> codepoint of the --deep suites with this key exchange."""
    return {
        name: code for code, name in DEEP_CIPHER_SUITES.items()
        if (profile.suite_key_exchange(name, "TLSv1.2") or ("",))[0] == kind
    }


def tls12_curves(names: list[str]) -> list[str]:
    """Those of `names` a TLS 1.2 client can ask for as a curve. The ffdhe groups are left out:
    a TLS 1.2 server names no DHE group, and its modulus is read instead."""
    codes = tls_groups()
    return [
        name for name in profile.tls_group_names_for_version(names, "TLSv1.2")
        if name in codes and not profile.is_post_quantum(name) and not name.startswith("ffdhe")
    ]


async def enumerate_tls12_groups(
    host: str,
    port: int,
    groups: list[str],
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
    deadline: float = 0.0,
    accepted_suites: list[str] | None = None,
    certificate_curve: str | None = None,
    silent_limit: int = SILENT_OFFERS_LIMIT,
) -> tuple[list[str], list[str]]:
    """(accepted, unanswered) curves on TLS 1.2, each offered alone in a connection of its own.

    Accepted means the server's ServerKeyExchange names the curve. An alert is a refusal, and so
    is a reset or a close that happens twice. The time limit and the stop after silence are those
    of enumerate_cipher_suites, and so is the reason to ask one at a time.

    `accepted_suites` are the suites already seen to be accepted: their ECDHE suites are offered.

    A server with an ECDSA certificate may refuse a client that does not list the certificate's
    own curve, as OpenSSL does, whatever it thinks of the curve asked about. So where such
    a server took no other curve alone, each refused one is offered again with the certificate's
    behind it. A server that then picks the certificate's curve has not said whether it would
    take the other: unanswered.
    """
    codes = tls_groups()
    known = _suites_by_exchange("ecdhe")
    suites = [known[name] for name in accepted_suites or [] if name in known] or list(known.values())
    loop = asyncio.get_running_loop()
    ends = loop.time() + max(deadline, 0.0)

    async def offer(offered: list[int]) -> str:
        """"accepted", "refused", "unanswered", or "cut" for a reset or a close."""
        wait = min(timeout, ends - loop.time())
        if wait <= 0:
            return "unanswered"
        sent = heard = False
        writer: asyncio.StreamWriter | None = None
        try:
            async with asyncio.timeout(wait):
                reader, writer = await asyncio.open_connection(host, port)
                await _upgrade(reader, writer, protocol, starttls_prelude)
                writer.write(_legacy_client_hello(
                    host, only=suites, signature_schemes=DEEP_SIGNATURE_SCHEMES, groups=offered,
                ))
                sent = True
                await writer.drain()
                async for message_type, body in _handshake_messages(reader, skip_warnings=True):
                    heard = True
                    if message_type == 12:
                        if len(body) < 3 or body[0] != 3:
                            return "unanswered"
                        curve = int.from_bytes(body[1:3], "big")
                        if curve == offered[0]:
                            return "accepted"
                        # Its certificate's curve, or one nobody offered: an old server that
                        # does not read the list, and so has not taken this one.
                        return "unanswered" if curve in offered else "refused"
                    if message_type == 14:
                        return "unanswered"
                return "refused"
        except TimeoutError:
            return "unanswered"
        except OSError:
            return "cut" if sent and not heard else "unanswered"
        except asyncio.IncompleteReadError as error:
            # A close where a record would begin is a cut. One inside a record is an answer that
            # cannot be read, such as plain HTTP taken for a record header.
            closed = error.expected == 5 and not error.partial
            return "cut" if sent and not heard and closed else "unanswered"
        except (asyncio.LimitOverrunError, ValueError, struct.error):
            return "unanswered"
        finally:
            await close_quietly(writer)

    silent = 0

    async def ask(offered: list[int]) -> str:
        nonlocal silent
        if silent >= silent_limit:
            return "unanswered"
        started = loop.time()
        outcome = await offer(offered)
        if outcome == "cut":
            outcome = await offer(offered)
            outcome = "refused" if outcome == "cut" else outcome
        # Silence is a wait that ran out. An answer that says nothing clear is not silence.
        silent = silent + 1 if outcome == "unanswered" and loop.time() - started >= timeout * 0.9 else 0
        return outcome

    # One at a time, as enumerate_cipher_suites does and for the same reason.
    outcomes = {name: await ask([codes[name]]) for name in groups}
    own = codes.get(certificate_curve or "") or {name: code for code, name in BRAINPOOL_CURVES.items()}.get(certificate_curve or "")
    if own is not None and not any(
        outcome == "accepted" for name, outcome in outcomes.items() if codes[name] != own
    ):
        for name, outcome in outcomes.items():
            if outcome == "refused" and codes[name] != own:
                outcomes[name] = await ask([codes[name], own])
    return (
        [name for name, outcome in outcomes.items() if outcome == "accepted"],
        [name for name, outcome in outcomes.items() if outcome == "unanswered"],
    )


# RFC 6066, section 8: status_request for one OCSP response, with no responder and no extension.
_STATUS_REQUEST = _extension(5, bytes([1, 0, 0, 0, 0]))


async def probe_ocsp_stapling(
    host: str,
    port: int,
    suites: list[str],
    timeout: float = 5.0,
    protocol: str | None = None,
    starttls_prelude: Prelude | None = None,
) -> ExtensionResult:
    """Does the server send an OCSP response with its certificate to a TLS 1.2 client that asks?

    TLS 1.2 because its answer is in the clear. The response is not opened: what it says of the
    certificate, and whether it is signed and up to date, is not looked at. Some servers fetch
    the response only once asked, so "no" is the answer to this one connection.
    """
    codes = {name: code for code, name in DEEP_CIPHER_SUITES.items()}
    offered = [codes[name] for name in suites if name in codes]
    if not offered or timeout <= 0:
        return ExtensionResult(None, "not_testable", "not_asked")
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(host, port)
            await _upgrade(reader, writer, protocol, starttls_prelude)
            writer.write(_legacy_client_hello(
                host, only=offered, signature_schemes=DEEP_SIGNATURE_SCHEMES, groups=with_brainpool(deep_groups()),
                more_extensions=_STATUS_REQUEST,
            ))
            await writer.drain()
            certificate_seen = False
            async for message_type, body in _handshake_messages(reader, skip_warnings=True):
                if message_type == 11:
                    certificate_seen = True
                elif message_type == 22 and certificate_seen:
                    length = int.from_bytes(body[1:4], "big")
                    if len(body) < 5 or body[0] != 1 or length != len(body) - 4:
                        raise ValueError("malformed_certificate_status")
                    return ExtensionResult(True, "supported", "certificate_status")
                elif message_type in (12, 14) and certificate_seen:
                    return ExtensionResult(False, "not_supported", "no_certificate_status")
            return ExtensionResult(None, "not_testable", "no_certificate")
    except TimeoutError:
        return ExtensionResult(None, "not_testable", "timeout")
    except (asyncio.IncompleteReadError, ValueError, struct.error) as error:
        return ExtensionResult(None, "not_testable", str(error) or type(error).__name__)
    except OSError as error:
        return ExtensionResult(None, "not_testable", f"connection:{error}")
    finally:
        await close_quietly(writer)
