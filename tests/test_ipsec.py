"""IKEv2 probe and IPsec scoring."""
import asyncio
import struct

import pytest

from pqc_scan import cli, profile
from pqc_scan.ike_probe import (
    DH_GROUP_NAMES,
    IKEObservation,
    _ike_sa_init,
    _key_exchange_value,
    _parse_response,
)
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, probe_ipsec
from pqc_scan.scoring import Scorer


def test_ike_sa_init_is_a_well_formed_initiator_packet():
    spi = b"\x01" * 8
    packet = _ike_sa_init(spi)
    assert packet[:8] == spi
    assert packet[8:16] == b"\x00" * 8      # responder SPI is zero on the first message
    assert packet[16] == 33                  # first payload is SA
    assert packet[17] == 0x20                # IKE version 2.0
    assert packet[18] == 34                  # exchange type IKE_SA_INIT
    assert packet[19] == 0x08                # initiator flag
    assert struct.unpack(">I", packet[24:28])[0] == len(packet)


def test_ecp_key_exchange_value_is_a_real_point_not_random_bytes():
    # Responders validate that an ECP public value is on the curve, so random bytes get
    # rejected and we learn nothing. Two coordinates, no 0x04 tag, per RFC 5903.
    assert len(_key_exchange_value(20)) == 96
    assert len(_key_exchange_value(19)) == 64
    assert _key_exchange_value(20) != _key_exchange_value(20)


def test_parse_response_reads_the_chosen_transforms():
    def transform(last, ttype, tid, attrs=b""):
        return struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs

    transforms = (
        transform(False, 1, 20, struct.pack(">HH", 0x800E, 256))   # ENCR_AES_GCM_16, 256-bit
        + transform(False, 2, 7)                                    # PRF_HMAC_SHA2_512
        + transform(False, 3, 0)                                    # NONE
        + transform(True, 4, 20)                                    # ECP_384
    )
    proposal = struct.pack(">BBHBBBB", 0, 0, 8 + len(transforms), 1, 1, 0, 4) + transforms
    sa = struct.pack(">BBH", 0, 0, 4 + len(proposal)) + proposal
    header = b"\x02" * 8 + b"\x03" * 8 + bytes([33, 0x20, 34, 0x20]) + struct.pack(">II", 0, 28 + len(sa))

    observation = IKEObservation()
    _parse_response(header + sa, observation)
    assert observation.version_major == 2
    assert observation.encryption == "ENCR_AES_GCM_16"
    assert observation.encryption_key_bits == 256
    assert observation.prf == "PRF_HMAC_SHA2_512"
    assert observation.integrity == "NONE"
    assert observation.dh_group == "ECP_384"


def test_invalid_ke_payload_reveals_the_group_the_responder_wants():
    # NOTIFY body: protocol id, SPI size, notify type, then the data - here the group.
    body = struct.pack(">BBH", 0, 0, 17) + struct.pack(">H", 20)
    notify = struct.pack(">BBH", 0, 0, 4 + len(body)) + body
    header = b"\x02" * 8 + b"\x03" * 8 + bytes([41, 0x20, 34, 0x20]) + struct.pack(">II", 0, 28 + len(notify))
    observation = IKEObservation()
    _parse_response(header + notify, observation)
    assert observation.dh_group == "ECP_384"
    assert observation.notify_errors == ["INVALID_KE_PAYLOAD:ECP_384"]


@pytest.mark.parametrize(
    "category,name,expected",
    [
        ("encryption", "ENCR_AES_GCM_16", "APPROVED"),     # ISM-1771's stated preference
        ("encryption", "ENCR_3DES", "NOT_APPROVED"),
        ("prf", "PRF_HMAC_SHA2_512", "APPROVED"),          # ISM-1772's stated preference
        ("prf", "PRF_HMAC_SHA1", "NOT_APPROVED"),
        ("integrity", "NONE", "APPROVED"),                 # ISM-0998 prefers NONE with AEAD
        ("dh_groups", "ECP_384", "TRANSITIONAL"),          # ISM-0999's stated preference
        ("dh_groups", "MODP_1024", "NOT_APPROVED"),
    ],
)
def test_ipsec_classifications_follow_the_ism(category, name, expected):
    assert RuleEngine().classify_ipsec(category, name) == expected


def _finding(monkeypatch, observation):
    async def fake(host, port, timeout, *a, **k):
        return observation

    monkeypatch.setattr("pqc_scan.probes.probe_ike", fake)
    context = ProbeContext(engine=RuleEngine())
    finding = asyncio.run(probe_ipsec(Target(hostname="gw.example", port=500, protocol="ipsec"), context))
    Scorer().calculate_scores(finding, {}, context.engine)
    return finding


def test_classical_ecdh_gateway_is_not_reported_as_hybrid(monkeypatch):
    # ECP_384 is TRANSITIONAL because ISM-0999 PREFERS it, not because it resists quantum
    # attack. Reading readiness off the classification reported plain ECDH as HYBRID.
    finding = _finding(monkeypatch, IKEObservation(
        responded=True, version_major=2, encryption="ENCR_AES_GCM_16",
        prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_384",
    ))
    assert finding.pq_readiness == "classical_only"
    assert finding.pq_status == "not_supported"


def test_mlkem_gateway_is_post_quantum(monkeypatch):
    finding = _finding(monkeypatch, IKEObservation(
        responded=True, version_major=2, encryption="ENCR_AES_GCM_16",
        prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ML_KEM_1024",
    ))
    assert finding.pq_readiness == "pure_pq_approved"


def test_integrity_none_without_an_aead_cipher_is_a_finding(monkeypatch):
    # ISM-0998 permits NONE only alongside AES-GCM. With a CBC cipher, NONE means the
    # exchange has no integrity protection at all - which the transform name alone hides.
    finding = _finding(monkeypatch, IKEObservation(
        responded=True, version_major=2, encryption="ENCR_AES_CBC",
        prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_384",
    ))
    assert "ipsec_no_integrity_without_aead" in finding.validation_failures


def test_ikev1_only_responder_fails_ism_1233(monkeypatch):
    finding = _finding(monkeypatch, IKEObservation(
        responded=True, version_major=1, encryption="ENCR_3DES",
        prf="PRF_HMAC_SHA1", integrity="AUTH_HMAC_SHA1_96", dh_group="MODP_1024",
    ))
    assert "ike_version_not_approved" in finding.validation_failures
    assert finding.confidentiality_score == 100


def test_unreachable_responder_is_not_testable_rather_than_compliant(monkeypatch):
    finding = _finding(monkeypatch, IKEObservation(not_testable_reason="no_ike_response"))
    assert finding.not_testable_reason == "no_ike_response"
    assert finding.pq_readiness == "unknown"
    assert finding.confidentiality_score is None


def test_every_dh_group_name_is_unique():
    assert len(set(DH_GROUP_NAMES.values())) == len(DH_GROUP_NAMES)


def test_a_cookie_notify_is_recognised():
    # A gateway protecting itself against half-open SAs answers with COOKIE instead of an SA.
    # It sits in the non-error notify range, so an earlier version ignored it and measured
    # nothing against any loaded gateway - which is most production gateways.
    from pqc_scan.ike_probe import NOTIFY_COOKIE

    cookie = b"\xab" * 24
    body = struct.pack(">BBH", 0, 0, NOTIFY_COOKIE) + cookie
    notify = struct.pack(">BBH", 0, 0, 4 + len(body)) + body
    header = b"\x02" * 8 + b"\x03" * 8 + bytes([41, 0x20, 34, 0x20]) + struct.pack(">II", 0, 28 + len(notify))
    observation = IKEObservation()
    _parse_response(header + notify, observation)
    assert observation.cookie == cookie
    assert observation.notify_errors == []          # a cookie is a challenge, not an error


def test_a_cookie_retry_leads_with_the_cookie_payload():
    from pqc_scan.ike_probe import _sa_init_body

    spi = b"\x07" * 8
    body = _sa_init_body()
    packet = _ike_sa_init(spi, cookie=b"\xcd" * 24, body=body)
    assert packet[16] == 41                          # RFC 7296: the cookie notify comes first
    assert packet[:8] == spi
    assert struct.unpack(">I", packet[24:28])[0] == len(packet)


def test_a_cookie_retry_resends_an_identical_body():
    # The responder derives its cookie from our nonce and SPI, so a retry carrying a fresh
    # nonce is a different request and earns another cookie - an infinite loop, not a probe.
    from pqc_scan.ike_probe import _sa_init_body

    spi, body = b"\x07" * 8, _sa_init_body()
    first = _ike_sa_init(spi, body=body)
    retry = _ike_sa_init(spi, cookie=b"\xcd" * 24, body=body)
    assert body in first and body in retry


def test_transforms_are_read_past_a_non_zero_spi():
    # RFC 7296 3.3.1: the proposal header is 8 bytes PLUS the declared SPI. Reading from a
    # fixed offset of 8 produced plausible but wrong transform names whenever a responder
    # echoed an SPI - and a wrong name in a compliance report is worse than no answer.
    def transform(last, ttype, tid):
        return struct.pack(">BBHBBH", 0 if last else 3, 0, 8, ttype, 0, tid)

    spi = b"\x09" * 8
    transforms = transform(False, 1, 20) + transform(False, 2, 7) + transform(True, 4, 20)
    proposal = (
        struct.pack(">BBHBBBB", 0, 0, 8 + len(spi) + len(transforms), 1, 1, len(spi), 3)
        + spi + transforms
    )
    sa = struct.pack(">BBH", 0, 0, 4 + len(proposal)) + proposal
    header = b"\x02" * 8 + b"\x03" * 8 + bytes([33, 0x20, 34, 0x20]) + struct.pack(">II", 0, 28 + len(sa))

    observation = IKEObservation()
    _parse_response(header + sa, observation)
    assert observation.encryption == "ENCR_AES_GCM_16"
    assert observation.prf == "PRF_HMAC_SHA2_512"
    assert observation.dh_group == "ECP_384"


def test_a_malformed_proposal_length_is_rejected_not_read_past():
    proposal = struct.pack(">BBHBBBB", 0, 0, 4, 1, 1, 0, 1)      # length 4, below the header
    sa = struct.pack(">BBH", 0, 0, 4 + len(proposal)) + proposal
    header = b"\x02" * 8 + b"\x03" * 8 + bytes([33, 0x20, 34, 0x20]) + struct.pack(">II", 0, 28 + len(sa))
    with pytest.raises(ValueError):
        _parse_response(header + sa, IKEObservation())


def test_an_spi_longer_than_the_proposal_is_rejected():
    proposal = struct.pack(">BBHBBBB", 0, 0, 12, 1, 1, 200, 1)   # SPI overruns the proposal
    sa = struct.pack(">BBH", 0, 0, 4 + len(proposal)) + proposal
    header = b"\x02" * 8 + b"\x03" * 8 + bytes([33, 0x20, 34, 0x20]) + struct.pack(">II", 0, 28 + len(sa))
    with pytest.raises(ValueError):
        _parse_response(header + sa, IKEObservation())


# --------------------------------------------------------------------------------------
# ChaCha20-Poly1305 is an AEAD
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("transform", "aead"), [
    ("ENCR_AES_GCM_16", True), ("ENCR_AES_GCM_8", True), ("ENCR_AES_CCM_16", True),
    ("ENCR_CHACHA20_POLY1305", True),
    ("ENCR_AES_CBC", False), ("ENCR_AES_CTR", False), ("ENCR_3DES", False), ("ENCR_CAMELLIA_CBC", False),
    ("ENCR_NULL", False), (None, False), ("", False),
])
def test_which_ike_transforms_protect_integrity_themselves(transform, aead):
    from pqc_scan import profile

    assert profile.is_aead_transform(transform) is aead


def _banded(monkeypatch, observation):
    finding = _finding(monkeypatch, observation)
    scorer = Scorer()
    scorer.assign_readiness_band(finding)
    scorer.list_validation_failures(finding)
    return finding


def test_chacha20_poly1305_with_no_integrity_transform_is_not_called_unprotected(monkeypatch):
    """It was: the AEAD list had only GCM and CCM, so NONE beside ChaCha20-Poly1305 was read
    as an exchange with no integrity protection, a band 0 finding. RFC 7634 requires NONE
    there, because the transform protects integrity itself."""
    finding = _banded(monkeypatch, IKEObservation(
        responded=True, version_major=2, encryption="ENCR_CHACHA20_POLY1305",
        prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_384",
    ))
    assert "ipsec_no_integrity_without_aead" not in finding.validation_failures
    assert not any(item.startswith("ipsec_no_integrity_without_aead") for item in finding.rule_findings)
    # The ISM still does not approve ChaCha20, and still asks for AES-GCM. That is band 1.
    assert "ipsec_encryption_not_aes_gcm (ISM-1771)" in finding.rule_findings
    assert (finding.readiness_band, finding.readiness_band_name) == (1, "Dated")


def test_a_cipher_that_is_not_an_aead_with_no_integrity_transform_is_still_unprotected(monkeypatch):
    finding = _banded(monkeypatch, IKEObservation(
        responded=True, version_major=2, encryption="ENCR_AES_CBC",
        prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_384",
    ))
    assert "ipsec_no_integrity_without_aead" in finding.validation_failures
    assert finding.readiness_band == 0


# --------------------------------------------------------------------------------------
# Integrity NONE is accepted beside one cipher family only (ISM-0998)
# --------------------------------------------------------------------------------------

NONE_NOT_ALLOWED = "ipsec_integrity_none_not_allowed (ISM-0998)"


def _gateway(monkeypatch, encryption: str, integrity: str):
    return _banded(monkeypatch, IKEObservation(
        responded=True, version_major=2, encryption=encryption,
        prf="PRF_HMAC_SHA2_512", integrity=integrity, dh_group="ECP_384",
    ))


@pytest.mark.parametrize("encryption", ["ENCR_CHACHA20_POLY1305", "ENCR_AES_CCM_16"])
def test_none_beside_an_aead_that_is_not_aes_gcm_cites_ism_0998(monkeypatch, encryption):
    """ISM-0998 allows NONE "only with AES-GCM". The exchange is protected, so this is not the
    band 0 finding, and it must still be said."""
    finding = _gateway(monkeypatch, encryption, "NONE")
    assert NONE_NOT_ALLOWED in finding.rule_findings
    assert "ipsec_no_integrity_without_aead" not in finding.validation_failures
    assert finding.validation_failures == []
    assert (finding.readiness_band, finding.readiness_band_name) == (1, "Dated")


@pytest.mark.parametrize("encryption", ["ENCR_AES_GCM_16", "ENCR_AES_GCM_12", "ENCR_AES_GCM_8"])
def test_none_beside_aes_gcm_is_what_the_control_asks_for(monkeypatch, encryption):
    finding = _gateway(monkeypatch, encryption, "NONE")
    # No finding about integrity. The note on peer authentication names the integrity
    # transform too, and it is not one: every gateway carries it.
    assert not any(item.startswith("ipsec_") and "integrity" in item for item in finding.rule_findings)


def test_none_beside_a_cipher_that_is_not_an_aead_keeps_the_stronger_finding_alone(monkeypatch):
    finding = _gateway(monkeypatch, "ENCR_AES_CBC", "NONE")
    assert "ipsec_no_integrity_without_aead (ISM-0998)" in finding.rule_findings
    assert NONE_NOT_ALLOWED not in finding.rule_findings
    assert finding.readiness_band == 0


def test_an_integrity_transform_beside_chacha20_raises_nothing_about_none(monkeypatch):
    finding = _gateway(monkeypatch, "ENCR_CHACHA20_POLY1305", "AUTH_HMAC_SHA2_512_256")
    assert NONE_NOT_ALLOWED not in finding.rule_findings


def test_the_finding_changes_no_score_and_no_band(monkeypatch):
    """Agreed with the finding: it is listed with its control and nothing else moves."""
    with_rule = _gateway(monkeypatch, "ENCR_CHACHA20_POLY1305", "NONE")

    engine = RuleEngine()
    engine.rules = dict(engine.rules)
    engine.rules["ipsec"] = {key: value for key, value in engine.rules["ipsec"].items() if key != "integrity_none_only_with"}

    async def fake(host, port, timeout, *a, **k):
        return IKEObservation(
            responded=True, version_major=2, encryption="ENCR_CHACHA20_POLY1305",
            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_384",
        )

    monkeypatch.setattr("pqc_scan.probes.probe_ike", fake)
    context = ProbeContext(engine=engine)
    without_rule = asyncio.run(probe_ipsec(Target(hostname="gw.example", port=500, protocol="ipsec"), context))
    scorer = Scorer(engine)
    scorer.calculate_scores(without_rule, {}, engine)
    scorer.assign_readiness_band(without_rule)

    assert NONE_NOT_ALLOWED not in without_rule.rule_findings      # a profile that names no family
    for field in ("confidentiality_score", "authentication_score", "readiness_band", "pq_readiness"):
        assert getattr(with_rule, field) == getattr(without_rule, field), field
    assert [item for item in with_rule.rule_findings if item != NONE_NOT_ALLOWED] == without_rule.rule_findings


# --------------------------------------------------------------------------------------
# A group the profile does not list
# --------------------------------------------------------------------------------------

GROUP_NOT_LISTED = "(not observed: this profile does not list IKE group GROUP_1040, so its strength is not known)"


def _scored_gateway(monkeypatch, name: str, dh_group: str, encryption: str = "ENCR_AES_GCM_16", integrity: str = "NONE"):
    async def fake(host, port, timeout, *a, **k):
        return IKEObservation(
            responded=True, version_major=2, encryption=encryption, encryption_key_bits=256,
            prf="PRF_HMAC_SHA2_512", integrity=integrity, dh_group=dh_group,
        )

    monkeypatch.setattr("pqc_scan.probes.probe_ike", fake)
    engine = RuleEngine(name)
    finding = asyncio.run(probe_ipsec(Target(hostname="gw.example", port=500, protocol="ipsec"), ProbeContext(engine=engine)))
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


@pytest.mark.parametrize("name", profile.available_profiles())
def test_an_ike_group_the_profile_does_not_list_is_neither_good_nor_bad(name, monkeypatch):
    """The defect: a gateway on a group number no table lists was charged the weight of the
    unknown class and called classical. Under the ISM that read band 2, "Sound classical",
    with a confidentiality risk of 70 and no finding, on no evidence at all."""
    finding = _scored_gateway(monkeypatch, name, "GROUP_1040")
    assert finding.negotiated_group == "GROUP_1040"
    assert finding.confidentiality_score is None
    assert finding.confidentiality_explanation == (
        "Not measured (this profile does not list IKE group GROUP_1040, so its strength is not known)."
    )
    assert (finding.pq_readiness, finding.pq_status, finding.readiness_band) == ("unknown", "not_determinable", None)
    notes = [item for item in finding.rule_findings if item.startswith("ipsec_dh_group")]
    assert len(notes) == 1 and notes[0].endswith(GROUP_NOT_LISTED)


def test_the_other_transforms_of_such_a_gateway_are_judged_as_always(monkeypatch):
    unlisted = _scored_gateway(monkeypatch, "asd_ism", "GROUP_1040", encryption="ENCR_3DES", integrity="AUTH_HMAC_SHA1_96")
    listed = _scored_gateway(monkeypatch, "asd_ism", "ECP_384", encryption="ENCR_3DES", integrity="AUTH_HMAC_SHA1_96")

    def named(finding):
        return [item for item in finding.rule_findings if item.startswith("ipsec_transform_not_accepted")]

    # What was read beside the group is still judged, and named the same way.
    assert named(unlisted) and named(unlisted) == named(listed)
    assert unlisted.authentication_explanation == listed.authentication_explanation


def test_a_listed_group_is_scored_and_banded_as_before(monkeypatch):
    finding = _scored_gateway(monkeypatch, "asd_ism", "ECP_384")
    assert finding.confidentiality_score is not None and finding.readiness_band == 2
    assert not any("not observed: this profile does not list" in item for item in finding.rule_findings)


# --------------------------------------------------------------------------------------
# An IKE row has no authentication score
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", profile.available_profiles())
@pytest.mark.parametrize("integrity", ["NONE", "AUTH_HMAC_SHA2_256_128", "AUTH_HMAC_SHA1_96"])
def test_an_ike_row_has_no_authentication_score(name, integrity, monkeypatch):
    """The defect: the Auth risk of an IKE row was the weight of the integrity transform. On
    most gateways that is 0, and a 0 in that column reads as "authentication meets the
    profile", when who the gateway is was never seen. Peer authentication is settled in
    IKE_AUTH, which needs credentials."""
    encryption = "ENCR_AES_GCM_16" if integrity == "NONE" else "ENCR_AES_CBC"
    finding = _scored_gateway(monkeypatch, name, "ECP_384", encryption=encryption, integrity=integrity)
    assert finding.authentication_score is None
    lines = finding.authentication_explanation.split("\n    ")
    assert lines[0] == "Not measured (peer authentication is settled in IKE_AUTH, which needs credentials)."
    # The integrity transform is still classed and shown. It is in neither score.
    assert lines[1].startswith(f"integrity transform {integrity} -> ") and lines[1].endswith(", not scored")
    assert "(+" not in finding.authentication_explanation
    assert "integrity" not in (finding.confidentiality_explanation or "")
    notes = [item for item in finding.rule_findings if item.startswith("ike_peer_authentication")]
    assert len(notes) == 1 and notes[0].endswith("(not observed: it needs credentials)")


def test_a_rejected_integrity_transform_is_still_named_and_still_keeps_the_gateway_out_of_the_sound_band(monkeypatch):
    # Without a score for it, the finding and the band are what say a weak integrity
    # transform is weak. ECP_384 with AES-CBC would otherwise be a sound classical gateway.
    weak = _scored_gateway(monkeypatch, "asd_ism", "ECP_384", encryption="ENCR_AES_CBC", integrity="AUTH_HMAC_SHA1_96")
    sound = _scored_gateway(monkeypatch, "asd_ism", "ECP_384", encryption="ENCR_AES_GCM_16", integrity="NONE")
    named = [item for item in weak.rule_findings if item.startswith("ipsec_transform_not_accepted")]
    assert len(named) == 1 and "AUTH_HMAC_SHA1_96" in named[0]
    assert sound.readiness_band == 2 and weak.readiness_band is not None and weak.readiness_band < 2


# --------------------------------------------------------------------------------------
# An integrity transform the ISM approves only until 2030 is a note
# --------------------------------------------------------------------------------------

INTEGRITY_NOTE = "ipsec_integrity_not_approved_after_2030 (ISM-0998, informational): AUTH_HMAC_SHA2_256_128"


def _integrity_notes(finding) -> list[str]:
    return [item for item in finding.rule_findings if item.startswith("ipsec_integrity_not_approved_after_2030")]


@pytest.mark.parametrize(("dh_group", "encryption"), [
    ("ECP_384", "ENCR_AES_GCM_16"), ("ECP_384", "ENCR_AES_CBC"), ("ML_KEM_1024", "ENCR_AES_GCM_16"),
])
def test_hmac_sha256_integrity_is_noted_under_the_ism_and_changes_no_number_and_no_band(dh_group, encryption, monkeypatch):
    """ISM-0998 approves AUTH_HMAC_SHA2_256_128, and the ISM says HMAC-SHA256 will not be
    approved beyond 2030. Approved today, so a note, the same way as ML-KEM-768."""
    noted = _scored_gateway(monkeypatch, "asd_ism", dh_group, encryption=encryption, integrity="AUTH_HMAC_SHA2_256_128")
    other = _scored_gateway(monkeypatch, "asd_ism", dh_group, encryption=encryption, integrity="AUTH_HMAC_SHA2_512_256")
    assert _integrity_notes(noted) == [INTEGRITY_NOTE] and _integrity_notes(other) == []
    assert (noted.confidentiality_score, noted.authentication_score, noted.readiness_band) == (
        other.confidentiality_score, None, other.readiness_band,
    )
    assert noted.confidentiality_explanation == other.confidentiality_explanation


@pytest.mark.parametrize("integrity", ["NONE", "AUTH_HMAC_SHA2_384_192", "AUTH_HMAC_SHA2_512_256", "AUTH_HMAC_SHA1_96"])
def test_no_other_integrity_transform_carries_that_note(integrity, monkeypatch):
    assert _integrity_notes(_scored_gateway(monkeypatch, "asd_ism", "ECP_384", integrity=integrity)) == []


def test_the_note_is_listed_last_so_a_short_list_never_drops_another_line_for_it(monkeypatch):
    # The Markdown table shows three findings. A note ahead of the "not observed" line
    # would push that line out on a gateway with two breaches.
    finding = _scored_gateway(monkeypatch, "asd_ism", "MODP_1024", encryption="ENCR_3DES", integrity="AUTH_HMAC_SHA2_256_128")
    assert len(finding.rule_findings) > 3 and finding.rule_findings[-1] == INTEGRITY_NOTE
    assert finding.rule_findings[-2].startswith("ike_peer_authentication")


def test_a_sound_gateway_with_the_note_stays_in_the_sound_band(monkeypatch):
    finding = _scored_gateway(monkeypatch, "asd_ism", "ECP_384", integrity="AUTH_HMAC_SHA2_256_128")
    assert finding.readiness_band == 2


@pytest.mark.parametrize("name", profile.available_profiles())
def test_the_note_comes_from_the_profile_and_not_from_the_code(name, monkeypatch):
    engine = RuleEngine(name)
    finding = _scored_gateway(monkeypatch, name, "ECP_384", integrity="AUTH_HMAC_SHA2_256_128")
    declared = engine.class_findings("ipsec.integrity", finding.algorithms["mac"][0]["classification"])
    assert bool(_integrity_notes(finding)) == ("ipsec_integrity_not_approved_after_2030" in declared)


# --------------------------------------------------------------------------------------
# The band gate (--fail-on-band)
# --------------------------------------------------------------------------------------

def test_a_gateway_on_hmac_sha1_fails_the_band_gate(monkeypatch):
    """ECP_384 with AES-GCM and HMAC-SHA1 breaches ISM-0471. An IKE row has no authentication
    risk, so --fail-on-score sees its confidentiality risk alone and lets it through. The
    band gate is what stops it."""
    finding = _scored_gateway(monkeypatch, "asd_ism", "ECP_384", encryption="ENCR_AES_GCM_16", integrity="AUTH_HMAC_SHA1_96")
    assert any(item.startswith("ipsec_transform_not_accepted") for item in finding.rule_findings)
    assert (finding.readiness_band, finding.authentication_score) == (1, None)
    assert cli._policy_failures([finding], finding.confidentiality_score, None, False) == []
    assert cli._policy_failures([finding], None, None, False, 2) == ["gw.example:500: band 1 is below 2"]


def test_the_same_gateway_on_an_approved_integrity_transform_passes_it(monkeypatch):
    finding = _scored_gateway(monkeypatch, "asd_ism", "ECP_384", encryption="ENCR_AES_GCM_16", integrity="AUTH_HMAC_SHA2_512_256")
    assert finding.readiness_band == 2
    assert cli._policy_failures([finding], None, None, False, 2) == []


def test_a_gateway_that_could_not_be_judged_does_not_fail_the_band_gate_and_is_named(monkeypatch):
    # Unknown is neither good nor bad: no band, so not below N, and the run says it was not judged.
    finding = _scored_gateway(monkeypatch, "asd_ism", "GROUP_1040")
    assert finding.readiness_band is None
    assert cli._policy_failures([finding], None, None, False, 2) == []
    assert cli._not_gated_by_band([finding]) == ["gw.example:500"]


# --------------------------------------------------------------------------------------
# The breach gate (--fail-on-breach)
# --------------------------------------------------------------------------------------

def _breach_gate(finding):
    """The breach gate on one row: what it carries, the gate's failures, and whether the run
    names it as not judged."""
    scorer = Scorer(RuleEngine("asd_ism"))
    return (
        scorer.breaches(finding),
        cli._policy_failures([finding], None, None, False, None, scorer.breaches),
        cli._not_gated_by_band([finding], scorer.breaches),
    )


@pytest.mark.parametrize(("dh_group", "encryption", "band"), [
    ("ECP_384", "ENCR_AES_GCM_16", 1),
    ("ML_KEM_768", "ENCR_AES_GCM_16", 4),
    ("ML_KEM_1024", "ENCR_AES_GCM_16", 5),
    ("ML_KEM_1024", "ENCR_3DES", 5),
    ("GROUP_1040", "ENCR_AES_GCM_16", None),
])
def test_a_gateway_on_hmac_sha1_fails_the_breach_gate_at_any_band_and_with_none(dh_group, encryption, band, monkeypatch):
    """A rejected integrity transform breaches ISM-0471. Above the sound band the band is the
    key exchange alone, and an unlisted group has no band, so the band gate lets three of
    these five through. The breach gate reads what the row carries."""
    finding = _scored_gateway(monkeypatch, "asd_ism", dh_group, encryption=encryption, integrity="AUTH_HMAC_SHA1_96")
    assert finding.readiness_band == band
    carried, failures, not_judged = _breach_gate(finding)
    assert "mac AUTH_HMAC_SHA1_96" in carried
    assert ("cipher ENCR_3DES" in carried) == (encryption == "ENCR_3DES")
    assert failures == [f"gw.example:500: breach: {', '.join(carried)}"]
    # It was judged, and failed. So it is not named as not judged, band or no band.
    assert not_judged == []
    if band is None or band >= 2:
        assert cli._policy_failures([finding], None, None, False, 2) == []


@pytest.mark.parametrize(("dh_group", "integrity", "band"), [
    ("ML_KEM_768", "NONE", 4),
    ("ML_KEM_1024", "NONE", 5),
    ("ECP_384", "NONE", 2),
    # Approved today, and the note says so. A note is not a breach.
    ("ECP_384", "AUTH_HMAC_SHA2_256_128", 2),
    ("ML_KEM_768", "AUTH_HMAC_SHA2_256_128", 4),
])
def test_a_clean_gateway_passes_the_breach_gate(dh_group, integrity, band, monkeypatch):
    finding = _scored_gateway(monkeypatch, "asd_ism", dh_group, integrity=integrity)
    assert finding.readiness_band == band
    assert _breach_gate(finding) == ([], [], [])


def test_a_gateway_with_no_band_and_no_breach_is_named_as_not_judged(monkeypatch):
    finding = _scored_gateway(monkeypatch, "asd_ism", "GROUP_1040")
    assert finding.readiness_band is None
    assert _breach_gate(finding) == ([], [], ["gw.example:500"])


def test_a_disqualifier_is_a_breach(monkeypatch):
    # AES-CBC with no integrity transform takes the gateway to the bottom band.
    finding = _scored_gateway(monkeypatch, "asd_ism", "ECP_384", encryption="ENCR_AES_CBC", integrity="NONE")
    assert finding.readiness_band == 0
    assert "ipsec_no_integrity_without_aead" in _breach_gate(finding)[0]
