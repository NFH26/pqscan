"""The second IKE offer, sent only to a gateway that refused the first (R12)."""
import asyncio
import struct
import time

import pytest

from pqc_scan import ike_probe
from pqc_scan.discovery import _probe_port
from pqc_scan.ike_probe import (
    KE_LENGTHS,
    OFFERED_ENCRYPTION,
    WIDER_AEAD,
    WIDER_CIPHERS,
    WIDER_DH,
    WIDER_INTEGRITY,
    WIDER_PRF,
    _ike_sa_init,
    _key_exchange_value,
    _sa_init_body,
    probe_ike,
)
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, probe_ipsec
from pqc_scan.scoring import Scorer

AEAD = {number for number, _ in WIDER_AEAD}
SILENT, REFUSE = "silent", "refuse"


def _proposals(packet: bytes) -> list[list[tuple[int, int, int | None]]]:
    """Each proposal of a request as (transform type, number, key length), read strictly."""
    assert packet[16] == 33
    end = 28 + struct.unpack(">H", packet[30:32])[0]
    position, found = 32, []
    more = 2
    while more:
        more, _, length, number, protocol, spi, count = struct.unpack(">BBHBBBB", packet[position:position + 8])
        assert (number, protocol, spi) == (len(found) + 1, 1, 0)
        inner, stop, transforms, following = position + 8, position + length, [], 3
        while following:
            following, _, size, kind, _, value = struct.unpack(">BBHBBH", packet[inner:inner + 8])
            bits = struct.unpack(">HH", packet[inner + 8:inner + 12])[1] if size == 12 else None
            transforms.append((kind, value, bits))
            inner += size
        assert inner == stop and len(transforms) == count
        found.append(transforms)
        position = stop
    assert position == end
    return found


def _wide(group: int = 14) -> bytes:
    return _ike_sa_init(b"\x01" * 8, group, None, _sa_init_body(group, offer=ike_probe.WIDER))


# --- What is sent ---------------------------------------------------------------------------


def test_the_first_offer_is_as_it_was():
    (only,) = _proposals(_ike_sa_init(b"\x01" * 8))
    assert [(value, bits) for kind, value, bits in only if kind == 1] == list(OFFERED_ENCRYPTION)
    assert [value for kind, value, _ in only if kind == 2] == [7, 6, 5, 2]
    assert [value for kind, value, _ in only if kind == 3] == [14, 13, 12, 2, 0]
    assert [value for kind, value, _ in only if kind == 4] == [20, 19, 15, 16, 14, 2]


def test_the_wider_offer_keeps_the_two_kinds_of_cipher_apart():
    """RFC 7296, section 3.3: a cipher that protects integrity itself, and one that does not,
    go in a proposal each, and the first has no integrity transform."""
    aead, plain = _proposals(_wide())
    assert [(value, bits) for kind, value, bits in aead if kind == 1] == list(WIDER_AEAD)
    assert not [1 for kind, _, _ in aead if kind == 3]
    assert [(value, bits) for kind, value, bits in plain if kind == 1] == list(WIDER_CIPHERS)
    assert [value for kind, value, _ in plain if kind == 3] == list(WIDER_INTEGRITY)
    for proposal in (aead, plain):
        assert [value for kind, value, _ in proposal if kind == 2] == list(WIDER_PRF)
        assert [value for kind, value, _ in proposal if kind == 4] == list(WIDER_DH)


def test_every_cipher_is_in_the_right_proposal_and_has_the_key_length_it_needs():
    from pqc_scan.profile import is_aead_transform

    names = ike_probe.ENCRYPTION_NAMES
    assert all(is_aead_transform(names[number]) for number, _ in WIDER_AEAD)
    assert not any(is_aead_transform(names[number]) for number, _ in WIDER_CIPHERS)
    without = {names[number] for number, bits in WIDER_AEAD + WIDER_CIPHERS if bits is None}
    assert without == {"ENCR_CHACHA20_POLY1305", "ENCR_3DES"}
    assert {number for number, _ in OFFERED_ENCRYPTION} <= {number for number, _ in WIDER_AEAD + WIDER_CIPHERS}


def test_every_transform_and_group_has_a_name_and_a_key_exchange_value():
    assert set(WIDER_PRF) <= set(ike_probe.PRF_NAMES)
    assert set(WIDER_INTEGRITY) <= set(ike_probe.INTEGRITY_NAMES)
    for group in WIDER_DH:
        assert group in ike_probe.DH_GROUP_NAMES
        assert len(_key_exchange_value(group)) == KE_LENGTHS[group]


def test_a_brainpool_value_is_a_real_point():
    from cryptography.hazmat.primitives.asymmetric import ec

    for group, curve in ((29, ec.BrainpoolP384R1()), (30, ec.BrainpoolP512R1())):
        value = _key_exchange_value(group)
        ec.EllipticCurvePublicKey.from_encoded_point(curve, b"\x04" + value)


def test_the_request_fits_one_packet_with_the_group_it_starts_with():
    assert len(_wide()) < 1200


# --- A gateway on this machine --------------------------------------------------------------


class Gateway(asyncio.DatagramProtocol):
    """Picks a proposal as RFC 7296 says: every type it has must be in one proposal. `cookie`
    asks for a cookie first. `wide` is what it does with the wider offer, if not that."""

    def __init__(self, encryption, prf, group, integrity=None, cookie=False, wide=None):
        self.wanted = {1: encryption, 2: (prf, None), 4: (group, None)}
        if integrity is not None:
            self.wanted[3] = (integrity, None)
        self.cookie, self.wide, self.requests = cookie, wide, []

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.requests.append(data)
        head = data[:8] + b"\x03" * 8

        def send(kind: int, body: bytes) -> None:
            payload = struct.pack(">BBH", 0, 0, 4 + len(body)) + body
            self.transport.sendto(
                head + bytes([kind, 0x20, 34, 0x20]) + struct.pack(">II", 0, 28 + len(payload)) + payload, addr)

        if self.cookie and data[16] != 41:
            return send(41, struct.pack(">BBH", 0, 0, 16390) + b"\xab" * 16)
        if data[16] == 41:                                  # drop the cookie payload
            size = struct.unpack(">H", data[30:32])[0]
            data = data[:16] + b"\x21" + data[17:28] + data[28 + size:]
        offers = _proposals(data)
        if len(offers) == 2 and self.wide == SILENT:
            return None
        chosen = next((
            number for number, offer in enumerate(offers, 1)
            if all((kind, *pick) in offer for kind, pick in self.wanted.items())
            and (3 in self.wanted or not any(kind == 3 for kind, _, _ in offer))
        ), None)
        if chosen is None or (len(offers) == 2 and self.wide == REFUSE):
            return send(41, struct.pack(">BBH", 0, 0, 14))
        start = 28 + struct.unpack(">H", data[30:32])[0]
        if struct.unpack(">H", data[start + 4:start + 6])[0] != self.wanted[4][0]:
            return send(41, struct.pack(">BBHH", 0, 0, 17, self.wanted[4][0]))
        picks = sorted(self.wanted.items())
        blob = b""
        for place, (kind, (value, bits)) in enumerate(picks):
            extra = struct.pack(">HH", 0x800E, bits) if bits else b""
            blob += struct.pack(">BBHBBH", 3 if place < len(picks) - 1 else 0, 0, 8 + len(extra), kind, 0, value) + extra
        return send(33, struct.pack(">BBHBBBB", 0, 0, 8 + len(blob), chosen, 1, 0, len(picks)) + blob)


def _ask(gateway: Gateway, timeout: float = 5.0, call=probe_ike):
    async def run():
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: gateway, local_addr=("127.0.0.1", 0))
        try:
            return await call("127.0.0.1", transport.get_extra_info("sockname")[1], timeout)
        finally:
            transport.close()

    return asyncio.run(run())


@pytest.mark.parametrize("cookie", [False, True])
@pytest.mark.parametrize(("encryption", "prf", "group", "integrity", "expected"), [
    ((27, 256), 7, 20, None, ("ENCR_CAMELLIA_CCM_16", 256, "PRF_HMAC_SHA2_512", "NONE", "ECP_384")),
    ((28, None), 5, 31, None, ("ENCR_CHACHA20_POLY1305", None, "PRF_HMAC_SHA2_256", "NONE", "CURVE25519")),
    ((16, 128), 8, 29, None, ("ENCR_AES_CCM_16", 128, "PRF_AES128_CMAC", "NONE", "brainpoolP384r1")),
    ((13, 256), 7, 21, 14, ("ENCR_AES_CTR", 256, "PRF_HMAC_SHA2_512", "AUTH_HMAC_SHA2_512_256", "ECP_521")),
    ((24, 128), 6, 30, 8, ("ENCR_CAMELLIA_CTR", 128, "PRF_HMAC_SHA2_384", "AUTH_AES_CMAC_96", "brainpoolP512r1")),
    # Refused today for its proposal form alone: AES-GCM with no integrity transform beside it.
    ((20, 256), 7, 14, None, ("ENCR_AES_GCM_16", 256, "PRF_HMAC_SHA2_512", "NONE", "MODP_2048")),
])
def test_a_gateway_that_refuses_the_first_offer_is_measured(encryption, prf, group, integrity, expected, cookie):
    gateway = Gateway(encryption, prf, group, integrity, cookie=cookie)
    seen = _ask(gateway)
    assert (seen.encryption, seen.encryption_key_bits, seen.prf, seen.integrity, seen.dh_group) == expected
    assert "NO_PROPOSAL_CHOSEN" in seen.notify_errors and "WIDER_OFFER_SENT" in seen.notify_errors
    assert seen.not_testable_reason is None


def test_a_gateway_that_takes_the_first_offer_never_sees_the_second():
    gateway = Gateway((12, 256), 7, 14, 14)
    seen = _ask(gateway)
    assert (seen.encryption, seen.dh_group) == ("ENCR_AES_CBC", "MODP_2048")
    assert len(gateway.requests) == 1
    assert seen.notify_errors == []


def test_a_gateway_that_refuses_both_offers_is_not_measured_and_says_so():
    gateway = Gateway((27, 256), 7, 20, wide=REFUSE)
    seen = _ask(gateway)
    assert len(gateway.requests) == 2
    assert seen.responded and seen.encryption is None and seen.dh_group is None
    assert seen.notify_errors == ["NO_PROPOSAL_CHOSEN", "WIDER_OFFER_SENT", "NO_PROPOSAL_CHOSEN"]


def test_a_gateway_that_goes_silent_at_the_second_offer_keeps_its_refusal_and_ends_in_time():
    began = time.monotonic()
    seen = _ask(Gateway((27, 256), 7, 20, wide=SILENT), timeout=0.4)
    assert time.monotonic() - began < 3
    assert seen.responded and seen.encryption is None and seen.not_testable_reason is None
    assert seen.notify_errors == ["NO_PROPOSAL_CHOSEN", "WIDER_OFFER_SENT"]


def test_the_second_offer_has_one_time_limit_for_all_its_packets(monkeypatch):
    calls = []

    async def slow(host, port, timeout, offer="first", **_):
        calls.append(offer)
        if offer == "wider":
            await asyncio.sleep(30)
        return ike_probe.IKEObservation(responded=True, version_major=2, notify_errors=["NO_PROPOSAL_CHOSEN"])

    monkeypatch.setattr(ike_probe, "_ask", slow)
    began = time.monotonic()
    seen = asyncio.run(probe_ike("gw.example", 500, 0.1))
    assert time.monotonic() - began < 3
    assert calls == ["first", "wider"]
    assert seen.notify_errors == ["NO_PROPOSAL_CHOSEN", "WIDER_OFFER_SENT"]


def test_discovery_asks_only_once():
    gateway = Gateway((27, 256), 7, 20)
    found = _ask(gateway, call=lambda host, port, timeout: _probe_port(host, port, "ipsec", timeout))
    assert found is not None
    assert len(gateway.requests) == 1


# --- What the profiles make of it -----------------------------------------------------------


def _scored(monkeypatch, profile, level="", **seen):
    async def fake(*_, **__):
        return ike_probe.IKEObservation(responded=True, version_major=2, **seen)

    monkeypatch.setattr("pqc_scan.probes.probe_ike", fake)
    engine = RuleEngine(profile)
    target = Target(hostname="gw.example", port=500, protocol="ipsec", classification=level)
    finding = asyncio.run(probe_ipsec(target, ProbeContext(engine=engine)))
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def _rejected(finding) -> str:
    return next((line.split("): ")[1] for line in finding.rule_findings
                 if line.startswith("ipsec_transform_not_accepted")), "")


@pytest.mark.parametrize("cipher", [
    "ENCR_CAMELLIA_CTR", "ENCR_CAMELLIA_CCM_8", "ENCR_CAMELLIA_CCM_12", "ENCR_CAMELLIA_CCM_16", "ENCR_CAMELLIA_CBC"])
def test_the_ism_does_not_accept_camellia(monkeypatch, cipher):
    """ISM-1771 names AES. Every Camellia mode is judged alike, not one of them as unknown."""
    seen = _scored(monkeypatch, "asd_ism", encryption=cipher, encryption_key_bits=256,
                   prf="PRF_HMAC_SHA2_512", integrity="AUTH_HMAC_SHA2_512_256", dh_group="ECP_384")
    assert _rejected(seen) == cipher
    assert seen.readiness_band == 1


def test_the_ism_does_not_accept_the_cmac_transforms(monkeypatch):
    seen = _scored(monkeypatch, "asd_ism", encryption="ENCR_AES_CTR", encryption_key_bits=256,
                   prf="PRF_AES128_CMAC", integrity="AUTH_AES_CMAC_96", dh_group="ECP_384")
    assert _rejected(seen) == "PRF_AES128_CMAC, AUTH_AES_CMAC_96"


def test_ncs2_accepts_camellia_at_both_levels(monkeypatch):
    for level, group in (("basic", "ECP_384"), ("advanced", "ECP_521")):
        seen = _scored(monkeypatch, "nca_ncs2", level, encryption="ENCR_CAMELLIA_CCM_16", encryption_key_bits=256,
                       prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group=group)
        assert _rejected(seen) == "", level
        assert seen.readiness_band == 2, level


@pytest.mark.parametrize("profile", ["asd_ism", "nca_ncs2"])
def test_a_refusal_is_not_called_no_answer(monkeypatch, profile):
    seen = _scored(monkeypatch, profile, notify_errors=["NO_PROPOSAL_CHOSEN", "WIDER_OFFER_SENT"])
    assert seen.confidentiality_score is None and seen.readiness_band is None
    assert "refused every transform the scan offered" in seen.confidentiality_explanation
