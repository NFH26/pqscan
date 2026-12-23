"""IKE hybrids: ML-KEM as an additional key exchange beside a classical group (R22, RFC 9370)."""
import asyncio
import contextlib
import random
import struct
import time

import pytest

from pqc_scan import ike_probe
from pqc_scan.ike_probe import (
    DH_GROUP_NAMES,
    HYBRID_CHOSEN,
    HYBRID_DECLINED,
    HYBRID_UNCLEAR,
    IKEObservation,
    _ike_sa_init,
    _parse_response,
    _sa_init_body,
    probe_ike,
)
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, probe_ipsec
from pqc_scan.scoring import Scorer

SPI = b"\x01" * 8
INTERMEDIATE = struct.pack(">BBH", 0, 0, 16438)
REFUSAL = struct.pack(">BBH", 0, 0, 14)


def _payloads(packet: bytes) -> list[tuple[int, bytes]]:
    found, kind, position = [], packet[16], 28
    while kind:
        following, _, length = struct.unpack(">BBH", packet[position:position + 4])
        found.append((kind, packet[position + 4:position + length]))
        kind, position = following, position + length
    assert position == len(packet)
    return found


def _offers(packet: bytes) -> list[list[tuple[int, int]]]:
    """Each proposal as (transform type, number)."""
    sa = next(body for kind, body in _payloads(packet) if kind == 33)
    found, position = [], 0
    while position < len(sa):
        length = struct.unpack(">H", sa[position + 2:position + 4])[0]
        inner, transforms = position + 8, []
        while inner < position + length:
            size, kind, _, number = struct.unpack(">HBBH", sa[inner + 2:inner + 8])
            transforms.append((kind, number))
            inner += size
        found.append(transforms)
        position += length
    return found


def _answer(spi: bytes, transforms, *notifies: bytes) -> bytes:
    """An IKE_SA_INIT answer. `transforms` are (type, number[, key length])."""
    bodies = []
    if transforms:
        blob = b""
        for place, (kind, number, *bits) in enumerate(transforms):
            extra = struct.pack(">HH", 0x800E, bits[0]) if bits else b""
            blob += struct.pack(">BBHBBH", 3 if place < len(transforms) - 1 else 0, 0, 8 + len(extra), kind, 0, number) + extra
        bodies.append((33, struct.pack(">BBHBBBB", 0, 0, 8 + len(blob), 1, 1, 0, len(transforms)) + blob))
    bodies += [(41, notify) for notify in notifies]
    packet = b""
    for place, (_, body) in enumerate(bodies):
        packet += struct.pack(">BBH", bodies[place + 1][0] if place + 1 < len(bodies) else 0, 0, 4 + len(body)) + body
    return spi + b"\x03" * 8 + bytes([bodies[0][0], 0x20, 34, 0x20]) + struct.pack(">II", 0, 28 + len(packet)) + packet


CLASSICAL = [(1, 20, 256), (2, 7), (4, 20)]


class Gateway(asyncio.DatagramProtocol):
    """Answers a request with no additional key exchange with `first`, and one that has it with
    `hybrid`: a function of the requester's SPI that gives the packet, or None for silence."""

    def __init__(self, hybrid, first=lambda spi: _answer(spi, CLASSICAL)):
        self.hybrid, self.first, self.requests = hybrid, first, []

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.requests.append(data)
        asked = any(kind == 6 for offer in _offers(data) for kind, _ in offer)
        reply = (self.hybrid if asked else self.first)(data[:8])
        if reply is not None:
            self.transport.sendto(reply, addr)


def _ask(gateway: Gateway, timeout: float = 5.0, **options):
    async def run():
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: gateway, local_addr=("127.0.0.1", 0))
        try:
            return await probe_ike("127.0.0.1", transport.get_extra_info("sockname")[1], timeout, **options)
        finally:
            transport.close()

    return asyncio.run(run())


# --- What is sent ---------------------------------------------------------------------------


def test_the_offer_puts_the_hybrid_first_and_the_same_without_it_after():
    packet = _ike_sa_init(SPI, 20, None, _sa_init_body(20, ike_probe.HYBRID))
    aead, plain, aead_alone, plain_alone = _offers(packet)
    for with_kem, without in ((aead, aead_alone), (plain, plain_alone)):
        # RFC 9370: transform type 6, with ML-KEM-1024 (37) and ML-KEM-768 (36).
        assert [item for item in with_kem if item[0] == 6] == [(6, 37), (6, 36)]
        assert [item for item in with_kem if item[0] != 6] == without
    assert not [1 for kind, _ in aead if kind == 3]                 # RFC 7296, 3.3
    assert [number for kind, number in plain if kind == 3] == [14, 13, 12]


def test_the_offer_says_it_knows_the_exchange_a_hybrid_needs():
    """RFC 9370, 2.2.1: without this notify a gateway must skip the hybrid proposals."""
    def notifies(offer):
        return [body[2:4] for kind, body in _payloads(_ike_sa_init(SPI, 20, None, _sa_init_body(20, offer))) if kind == 41]

    assert struct.pack(">H", 16438) in notifies(ike_probe.HYBRID)
    assert struct.pack(">H", 16438) not in notifies(ike_probe.FIRST) + notifies(ike_probe.WIDER)


def test_the_request_fits_one_packet():
    assert len(_ike_sa_init(SPI, 20, None, _sa_init_body(20, ike_probe.HYBRID))) < 1200


# --- What comes back ------------------------------------------------------------------------


@pytest.mark.parametrize(("kem", "name"), [(36, "ML_KEM_768"), (37, "ML_KEM_1024")])
def test_a_gateway_that_takes_the_hybrid(kem, name):
    gateway = Gateway(lambda spi: _answer(spi, [*CLASSICAL, (6, kem)], INTERMEDIATE))
    seen = _ask(gateway, hybrid=True)
    assert seen.hybrid_offer == HYBRID_CHOSEN
    assert (seen.dh_group, seen.additional_key_exchange) == ("ECP_384", [(1, name)])
    assert (seen.encryption, seen.integrity) == ("ENCR_AES_GCM_16", "NONE")
    # It took P-384 a moment ago, so the second request starts with it.
    assert [struct.unpack(">H", body[:2])[0] for kind, body in _payloads(gateway.requests[1]) if kind == 34] == [20]


@pytest.mark.parametrize(("reply", "expected"), [
    (lambda spi: _answer(spi, CLASSICAL), HYBRID_DECLINED),
    (lambda spi: _answer(spi, [*CLASSICAL, (6, 0)], INTERMEDIATE), HYBRID_DECLINED),              # NONE
    (lambda spi: _answer(spi, [], REFUSAL), HYBRID_DECLINED),
    # Each of these breaks the RFC, so it is neither a yes nor a no.
    (lambda spi: _answer(spi, [*CLASSICAL, (6, 36)]), HYBRID_UNCLEAR),                            # no notify
    (lambda spi: _answer(spi, [*CLASSICAL, (6, 35)], INTERMEDIATE), HYBRID_UNCLEAR),              # not offered
    (lambda spi: _answer(spi, [*CLASSICAL, (7, 36)], INTERMEDIATE), HYBRID_UNCLEAR),              # not offered
    (lambda spi: _answer(spi, [*CLASSICAL, (6, 36), (7, 36)], INTERMEDIATE), HYBRID_UNCLEAR),     # twice
    (lambda spi: _answer(spi, [*CLASSICAL, (6, 36)], INTERMEDIATE)[:-6], HYBRID_UNCLEAR),         # cut short
    (lambda spi: _answer(b"\x09" * 8, [*CLASSICAL, (6, 36)], INTERMEDIATE), HYBRID_UNCLEAR),      # another SPI
])
def test_any_other_answer_leaves_the_result_as_it_was(reply, expected):
    plain, seen = _ask(Gateway(reply)), _ask(Gateway(reply), hybrid=True)
    assert seen.hybrid_offer == expected
    assert seen.additional_key_exchange == []
    for name in ("encryption", "encryption_key_bits", "prf", "integrity", "dh_group", "not_testable_reason", "errors"):
        assert getattr(seen, name) == getattr(plain, name), name


def test_a_gateway_that_goes_silent_keeps_its_result_and_ends_in_time():
    began = time.monotonic()
    seen = _ask(Gateway(lambda spi: None), timeout=0.4, hybrid=True)
    assert time.monotonic() - began < 3
    assert (seen.hybrid_offer, seen.dh_group) == (HYBRID_UNCLEAR, "ECP_384")
    assert seen.not_testable_reason is None


def test_a_gateway_that_takes_nothing_but_a_hybrid_is_measured():
    gateway = Gateway(lambda spi: _answer(spi, [*CLASSICAL, (6, 37)], INTERMEDIATE), first=lambda spi: _answer(spi, [], REFUSAL))
    seen = _ask(gateway, hybrid=True)
    assert (seen.hybrid_offer, seen.dh_group) == (HYBRID_CHOSEN, "ECP_384")
    assert len(gateway.requests) == 3                                # the first, the wider, the hybrid


def test_nothing_is_offered_where_nothing_answered_or_nobody_asked():
    silent = Gateway(lambda spi: None, first=lambda spi: None)
    assert _ask(silent, timeout=0.2, hybrid=True).hybrid_offer is None
    assert all(kind != 6 for packet in silent.requests for offer in _offers(packet) for kind, _ in offer)
    off = Gateway(lambda spi: None)
    assert _ask(off).hybrid_offer is None
    assert len(off.requests) == 1


def test_the_hashes_of_the_first_answer_are_kept_where_the_second_has_none():
    listed = struct.pack(">BBHH", 0, 0, 16431, 4)
    gateway = Gateway(lambda spi: _answer(spi, [*CLASSICAL, (6, 37)], INTERMEDIATE),
                      first=lambda spi: _answer(spi, CLASSICAL, listed))
    assert _ask(gateway, hybrid=True).signature_hashes == ["SHA2-512"]


def test_the_parser_survives_mutation():
    """Any bytes: a list of bounded length with places 1 to 7, or a ValueError."""
    rng = random.Random(9370)
    seeds = [
        _answer(SPI, [*CLASSICAL, *((kind, rng.choice([0, 35, 36, 37])) for kind in range(6, 13))], INTERMEDIATE),
        _answer(SPI, [*CLASSICAL, (6, 36)], INTERMEDIATE, REFUSAL),
        _answer(SPI, [(6, 36)] * 200),
    ]
    for _ in range(8000):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(16, len(data))] = rng.randrange(256)
        if rng.random() < 0.3:
            data = data[:rng.randint(0, len(data))]
        observation = IKEObservation()
        with contextlib.suppress(ValueError, struct.error):
            _parse_response(bytes(data), observation)
        assert len(observation.additional_key_exchange) <= 255
        assert all(1 <= place <= 7 and isinstance(name, str) for place, name in observation.additional_key_exchange)


# --- What the profiles make of it -----------------------------------------------------------


def _scored(monkeypatch, profile, group, kem=None, level="", offer=HYBRID_CHOSEN):
    async def fake(*_, **__):
        return IKEObservation(
            responded=True, version_major=2, encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group=group, signature_hashes=["SHA2-512"],
            additional_key_exchange=[(1, kem)] if kem else [], hybrid_offer=offer)

    monkeypatch.setattr("pqc_scan.probes.probe_ike", fake)
    engine = RuleEngine(profile)
    target = Target(hostname="gw.example", port=500, protocol="ipsec", classification=level)
    finding = asyncio.run(probe_ipsec(target, ProbeContext(engine=engine)))
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


@pytest.mark.parametrize(("level", "group", "kem", "state", "band"), [
    ("basic", "ECP_384", "ML_KEM_768", "hybrid_accepted", 5),
    ("basic", "ECP_384", "ML_KEM_1024", "hybrid_accepted", 5),
    ("basic", "CURVE25519", "ML_KEM_768", "pq_not_paired", 4),
    ("basic", "GROUP_1040", "ML_KEM_768", "pq_not_paired", 4),
    ("advanced", "ECP_521", "ML_KEM_1024", "hybrid_accepted", 5),
    ("advanced", "ECP_521", "ML_KEM_768", "pq_below_level", 4),
    ("advanced", "ECP_384", "ML_KEM_1024", "pq_not_paired", 4),
])
def test_ncs2_judges_the_pair(monkeypatch, level, group, kem, state, band):
    seen = _scored(monkeypatch, "nca_ncs2", group, kem, level)
    assert (seen.pq_readiness, seen.readiness_band) == (state, band)
    assert seen.negotiated_group == f"{group}+{kem}"
    assert seen.observations["additional_key_exchange"] == [f"ADDKE1:{kem}"]
    assert any(line.startswith("key_exchange_not_paired") for line in seen.rule_findings) == (state == "pq_not_paired")


@pytest.mark.parametrize("level", ["", "S", "TS"])
@pytest.mark.parametrize(("kem", "noted"), [("ML_KEM_768", True), ("ML_KEM_1024", False)])
def test_the_ism_judges_the_pair_as_a_tls_hybrid(monkeypatch, level, kem, noted):
    seen = _scored(monkeypatch, "asd_ism", "ECP_384", kem, level)
    assert (seen.pq_readiness, seen.readiness_band) == ("hybrid_transitional", 4)
    assert "(ISM-1995, ISM-1996)" in seen.confidentiality_explanation
    # ISM-1995 prefers ML-KEM-1024.
    assert any(line.startswith("key_exchange_transitional") for line in seen.rule_findings) == noted


@pytest.mark.parametrize("profile", ["asd_ism", "nca_ncs2"])
def test_an_unclear_answer_is_not_observed_and_changes_nothing_else(monkeypatch, profile):
    declined = _scored(monkeypatch, profile, "ECP_384", offer=HYBRID_DECLINED)
    unclear = _scored(monkeypatch, profile, "ECP_384", offer=HYBRID_UNCLEAR)
    assert (declined.confidentiality_score, declined.readiness_band) == (unclear.confidentiality_score, unclear.readiness_band)
    extra = [line for line in unclear.rule_findings if line not in declined.rule_findings]
    assert len(extra) == 1 and extra[0].startswith("ipsec_hybrid (") and "(not observed: " in extra[0]


def test_the_ncs2_pairs_follow_its_table_of_groups():
    """The groups of an accepted pair are the accepted classical groups of that level, no more."""
    for level in ("basic", "advanced"):
        engine = RuleEngine("nca_ncs2").for_target(Target(hostname="gw.example", classification=level))
        accepted = [rule for rule in engine.rules["ipsec"]["hybrids"] if rule["classification"] == "ACCEPTED"]
        assert len(accepted) == 1
        assert set(accepted[0]["groups"]) == set(engine.rules["ipsec"]["dh_groups"]["NOT_QUANTUM_SAFE"]), level


@pytest.mark.parametrize("profile", ["asd_ism", "nca_ncs2"])
def test_every_name_in_the_rules_is_one_the_probe_can_report(profile):
    engine = RuleEngine(profile)
    levels = [engine.rules, *(engine.rules.get("levels") or {}).values()]
    for rule in (rule for block in levels for rule in (block.get("ipsec") or {}).get("hybrids") or []):
        assert set(rule["kems"]) <= {DH_GROUP_NAMES[kem] for kem in ike_probe.HYBRID_KEMS}
        assert set(rule.get("groups") or []) <= set(DH_GROUP_NAMES.values())
