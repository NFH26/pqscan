"""The hashes an IKE gateway says it allows in signatures (RFC 7427): R19, NCS2-4-1-1, NCS2-2-3."""
import asyncio
import contextlib
import random
import struct

import pytest

from pqc_scan.ike_probe import (
    MAX_SIGNATURE_HASHES,
    NOTIFY_SIGNATURE_HASH_ALGORITHMS,
    IKEObservation,
    _ike_sa_init,
    _parse_response,
    _signature_hashes,
    probe_ike,
)
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, probe_ipsec
from pqc_scan.scoring import Scorer

SPI = b"\x02" * 8


def _notify(numbers, spi: bytes = b"", kind: int = NOTIFY_SIGNATURE_HASH_ALGORITHMS) -> bytes:
    return struct.pack(">BBH", 0, len(spi), kind) + spi + struct.pack(f">{len(numbers)}H", *numbers)


def _answer(notify: bytes | None, spi: bytes = SPI) -> bytes:
    """An IKE_SA_INIT answer that chose AES-GCM, SHA-512 and P-384, with or without a notify."""
    chosen = [(1, 20, struct.pack(">HH", 0x800E, 256)), (2, 7, b""), (4, 20, b"")]
    transforms = b"".join(
        struct.pack(">BBHBBH", 3 if place < 2 else 0, 0, 8 + len(extra), kind, 0, number) + extra
        for place, (kind, number, extra) in enumerate(chosen)
    )
    proposal = struct.pack(">BBHBBBB", 0, 0, 8 + len(transforms), 1, 1, 0, 3) + transforms
    body = struct.pack(">BBH", 41 if notify is not None else 0, 0, 4 + len(proposal)) + proposal
    if notify is not None:
        body += struct.pack(">BBH", 0, 0, 4 + len(notify)) + notify
    return spi + b"\x03" * 8 + bytes([33, 0x20, 34, 0x20]) + struct.pack(">II", 0, 28 + len(body)) + body


def _payloads(packet: bytes) -> list[tuple[int, bytes]]:
    found, kind, position = [], packet[16], 28
    while kind:
        following, _, length = struct.unpack(">BBH", packet[position:position + 4])
        found.append((kind, packet[position + 4:position + length]))
        kind, position = following, position + length
    assert position == len(packet)
    return found


# --- The probe ------------------------------------------------------------------------------


@pytest.mark.parametrize("cookie", [None, b"\xcd" * 24])
def test_the_request_ends_with_our_own_list(cookie):
    payloads = _payloads(_ike_sa_init(SPI, cookie=cookie))
    assert [kind for kind, _ in payloads] == ([41] if cookie else []) + [33, 34, 40, 41]
    # RFC 7427, section 4: protocol 0, no SPI, type 16431, then the hash numbers.
    assert payloads[-1][1] == bytes([0, 0]) + struct.pack(">H5H", 16431, 4, 3, 2, 5, 1)


def test_the_list_is_read_beside_the_transforms():
    observation = IKEObservation()
    _parse_response(_answer(_notify([2, 3, 4, 5])), observation)
    assert observation.signature_hashes == ["SHA2-256", "SHA2-384", "SHA2-512", "Identity"]
    assert observation.dh_group == "ECP_384"
    assert observation.notify_errors == []


@pytest.mark.parametrize(("body", "expected"), [
    (_notify([1, 6, 7]), ["SHA1", "STREEBOG_256", "STREEBOG_512"]),
    (_notify([4, 4, 2, 4]), ["SHA2-512", "SHA2-256"]),
    (_notify([0, 9, 1024]), ["HASH_0", "HASH_9", "HASH_1024"]),
    (_notify([2], spi=b"\xaa" * 4), ["SHA2-256"]),
    (_notify([]), []),
    (_notify([2]) + b"\x00", None),                                          # half a number
    (struct.pack(">BBH", 0, 200, 16431) + b"\x00\x02", None),                # an SPI past the end
    (_notify([2] * MAX_SIGNATURE_HASHES), ["SHA2-256"]),
    (_notify([2] * (MAX_SIGNATURE_HASHES + 1)), None),
])
def test_what_each_list_reads_as(body, expected):
    assert _signature_hashes(body) == expected


def test_a_broken_list_does_not_lose_the_transforms():
    observation = IKEObservation()
    _parse_response(_answer(_notify([2]) + b"\x00"), observation)
    assert observation.signature_hashes is None
    assert (observation.encryption, observation.dh_group) == ("ENCR_AES_GCM_16", "ECP_384")


def test_the_list_parser_survives_mutation():
    """Any bytes a gateway sends: a list of names of bounded length, None, or a ValueError."""
    rng = random.Random(7427)
    seeds = [_answer(_notify([1, 2, 3, 4, 5])), _answer(_notify([])), _answer(_notify([2], spi=b"\x01" * 9))]
    for _ in range(6000):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(28, len(data))] = rng.randrange(256)
        data = data[:rng.randint(28, len(data))] if rng.random() < 0.3 else data
        observation = IKEObservation()
        with contextlib.suppress(ValueError, struct.error):
            _parse_response(bytes(data), observation)
        names = observation.signature_hashes
        assert names is None or (len(names) <= MAX_SIGNATURE_HASHES and all(isinstance(n, str) for n in names))
    for _ in range(4000):
        body = rng.randbytes(rng.randint(4, 200))
        names = _signature_hashes(body)
        assert names is None or len(names) <= MAX_SIGNATURE_HASHES


def test_a_gateway_that_lists_its_hashes_only_when_asked_is_read():
    """Over a real socket: this one answers with a list only to a client that sent its own."""
    class Gateway(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            asked = any(kind == 41 and body[2:4] == struct.pack(">H", 16431) for kind, body in _payloads(data))
            self.transport.sendto(_answer(_notify([1, 2]) if asked else None, spi=data[:8]), addr)

    async def run():
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            Gateway, local_addr=("127.0.0.1", 0))
        try:
            return await probe_ike("127.0.0.1", transport.get_extra_info("sockname")[1], 5.0)
        finally:
            transport.close()

    observation = asyncio.run(run())
    assert observation.signature_hashes == ["SHA1", "SHA2-256"]
    assert observation.dh_group == "ECP_384"


# --- The finding ----------------------------------------------------------------------------


def _scored(monkeypatch, hashes, profile="nca_ncs2", classification="", responded=True):
    async def fake(host, port, timeout, *a, **k):
        if not responded:
            return IKEObservation(not_testable_reason="no_ike_response")
        return IKEObservation(
            responded=True, version_major=2, encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_521", signature_hashes=hashes)

    monkeypatch.setattr("pqc_scan.probes.probe_ike", fake)
    engine = RuleEngine(profile)
    target = Target(hostname="gw.example", port=500, protocol="ipsec", classification=classification)
    finding = asyncio.run(probe_ipsec(target, ProbeContext(engine=engine)))
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def _lines(finding) -> list[str]:
    return [item for item in finding.rule_findings if item.startswith("ike_signature_hash")]


REFERENCE = "(NCS2-4-1-1, NCS2-2-3)"


@pytest.mark.parametrize(("hashes", "level", "expected"), [
    (["SHA2-256", "SHA2-384", "SHA2-512", "Identity"], "basic", []),
    (["SHA1", "SHA2-256"], "basic", [f"ike_signature_hash_not_accepted {REFERENCE}: allowed: SHA1"]),
    (["STREEBOG_256", "STREEBOG_512"], "basic",
     [f"ike_signature_hash_not_accepted {REFERENCE}: allowed: STREEBOG_256, STREEBOG_512"]),
    (["SHA2-512", "Identity"], "advanced", []),
    (["SHA2-256", "SHA2-384", "SHA2-512"], "advanced",
     [f"ike_signature_hash_not_accepted {REFERENCE}: allowed: SHA2-256, SHA2-384"]),
    # A number nobody has named is neither good nor bad, and does not hide a rejected one.
    (["SHA1", "HASH_9"], "basic", [
        f"ike_signature_hash_not_accepted {REFERENCE}: allowed: SHA1",
        f"ike_signature_hashes {REFERENCE} (not observed: this profile does not list HASH_9)"]),
    (["Identity"], "basic", []),
    (None, "basic", [f"ike_signature_hashes {REFERENCE} (not observed: the gateway sent no list of the hashes it allows)"]),
    ([], "basic", [f"ike_signature_hashes {REFERENCE} (not observed: the gateway sent no list of the hashes it allows)"]),
])
def test_what_each_list_says_at_each_level(monkeypatch, hashes, level, expected):
    assert _lines(_scored(monkeypatch, hashes, classification=level)) == expected


def test_it_changes_no_score_and_no_band(monkeypatch):
    clean, weak, silent = (_scored(monkeypatch, hashes) for hashes in (["SHA2-512"], ["SHA1"], None))
    for name in ("confidentiality_score", "authentication_score", "pq_readiness", "readiness_band"):
        assert getattr(clean, name) == getattr(weak, name) == getattr(silent, name), name


def test_a_gateway_that_did_not_answer_carries_no_line(monkeypatch):
    finding = _scored(monkeypatch, None, responded=False)
    assert _lines(finding) == []
    assert "signature_hashes" not in finding.observations


def test_the_ism_has_no_such_rule(monkeypatch):
    finding = _scored(monkeypatch, ["SHA1"], profile="asd_ism")
    assert _lines(finding) == []
    assert "signature_hashes" not in finding.observations
