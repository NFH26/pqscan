"""Encrypted Client Hello configs, read from a DNS HTTPS record (RFC 9460, RFC 9849).

A site that offers ECH publishes its configs in the `ech` parameter of its HTTPS (or SVCB)
record. Each config names one HPKE KEM, and the KDF and AEAD pairs a client may use with it
(RFC 9180). That is all PQScan reads: the numbers, which reports name from the IANA HPKE
registry (common.yaml, hpke_names). The public key itself is skipped.

Every length is checked against the bytes that are there, so a hostile record raises
ValueError and never makes the reader allocate or loop.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

# SvcParamKey "ech" (RFC 9460, section 14.3.2).
ECH_PARAM = 5
# The ECHConfig version of RFC 9849. A config of another version is skipped, and named.
ECH_VERSION = 0xFE0D


@dataclass(frozen=True)
class EchConfig:
    """One ECH config: its HPKE KEM, and each (KDF, AEAD) pair it offers."""

    config_id: int
    kem: int
    suites: tuple[tuple[int, int], ...]
    public_name: str


class _Reader:
    """Reads a byte string front to back. Every read past the end raises ValueError."""

    def __init__(self, data: bytes, what: str) -> None:
        self.data, self.position, self.what = data, 0, what

    def take(self, size: int) -> bytes:
        end = self.position + size
        if size < 0 or end > len(self.data):
            raise ValueError(f"truncated_{self.what}")
        chunk = self.data[self.position:end]
        self.position = end
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int(struct.unpack(">H", self.take(2))[0])

    def vector(self, length_bytes: int) -> bytes:
        size = self.u8() if length_bytes == 1 else self.u16()
        return self.take(size)

    def left(self) -> int:
        return len(self.data) - self.position


def svc_params(rdata: bytes) -> dict[int, bytes]:
    """The SvcParams of one HTTPS or SVCB record: SvcParamKey -> value.

    The record is SvcPriority, an uncompressed TargetName, then the params. An alias record
    (priority 0) has none.
    """
    reader = _Reader(rdata, "svcb")
    priority = reader.u16()
    while True:
        length = reader.u8()
        if length == 0:
            break
        if length & 0xC0:
            raise ValueError("compressed_svcb_target")    # RFC 9460 section 2.2 forbids it
        reader.take(length)
    params: dict[int, bytes] = {}
    if priority == 0:
        return params
    while reader.left():
        key = reader.u16()
        params[key] = reader.vector(2)
    return params


def ech_configs(config_list: bytes) -> tuple[list[EchConfig], list[int]]:
    """The configs of an ECHConfigList that PQScan can read, and the versions of those it
    cannot. A list whose own length is wrong raises ValueError."""
    outer = _Reader(config_list, "ech")
    body = outer.vector(2)
    if outer.left():
        raise ValueError("ech_length_mismatch")
    reader = _Reader(body, "ech")
    read: list[EchConfig] = []
    skipped: list[int] = []
    while reader.left():
        version = reader.u16()
        contents = reader.vector(2)
        if version != ECH_VERSION:
            skipped.append(version)
            continue
        read.append(_contents(contents))
    return read, skipped


def _contents(contents: bytes) -> EchConfig:
    """ECHConfigContents (RFC 9849, section 4): key_config, maximum_name_length, public_name,
    extensions."""
    reader = _Reader(contents, "ech_config")
    config_id = reader.u8()
    kem = reader.u16()
    reader.vector(2)                                   # the public key, not read
    suites_bytes = reader.vector(2)
    if not suites_bytes or len(suites_bytes) % 4:
        raise ValueError("bad_ech_cipher_suites")
    suites = tuple(
        (int(kdf), int(aead))
        for kdf, aead in (struct.unpack(">HH", suites_bytes[i:i + 4]) for i in range(0, len(suites_bytes), 4))
    )
    reader.u8()                                        # maximum_name_length
    public_name = reader.vector(1).decode("ascii", "replace")
    reader.vector(2)                                   # extensions
    return EchConfig(config_id=config_id, kem=kem, suites=suites, public_name=public_name)
