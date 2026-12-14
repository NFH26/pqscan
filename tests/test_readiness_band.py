"""PQScan's 0-5 readiness band.

Deliberately not the PKI Consortium's PQCMM: that model rates a named product as shipped, on
evidence a handshake cannot see. These tests pin the distinction this band exists to make -
an endpoint that cannot do post-quantum and one that can but does not are both "classical",
and only the second is a configuration change away from done.
"""
import pytest

from pqc_scan.checks import _scored
from pqc_scan.models import HostFinding, Target
from pqc_scan.scoring import Scorer


def band(readiness, confidentiality, authentication, **kwargs) -> HostFinding:
    finding = HostFinding(target=Target(hostname="x.example"), **kwargs)
    finding.pq_readiness = readiness
    finding.confidentiality_score = confidentiality
    finding.authentication_score = authentication
    Scorer().assign_readiness_band(finding)
    return finding


def test_pure_pq_is_the_top_band():
    result = band("pure_pq_approved", 0, 0)
    assert result.readiness_band == 5
    assert result.readiness_band_name == "PQ approved"


def test_hybrid_in_use_is_band_four():
    assert band("hybrid_transitional", 30, 65).readiness_band == 4


def test_capable_but_not_negotiating_ranks_above_incapable():
    # The distinction the whole band exists for. Both endpoints are classical; one is a
    # preference line away from compliant and the other needs new software.
    capable = band("classical_only", 62, 38, groups_supported=["x25519", "X25519MLKEM768"])
    incapable = band("classical_only", 62, 38, groups_supported=["x25519", "secp256r1"])
    assert capable.readiness_band == 3
    assert capable.readiness_band_name == "PQ capable"
    assert incapable.readiness_band < capable.readiness_band


def test_pq_capability_is_read_from_either_group_list():
    from_probe = band("classical_only", 62, 38, pq_groups_supported=["MLKEM1024"])
    assert from_probe.readiness_band == 3


def test_sound_classical_is_band_two():
    assert band("classical_only", 40, 40).readiness_band == 2


def test_dated_classical_is_band_one():
    dated = band("classical_only", 100, 100, rule_findings=["tls_version_not_approved (ISM-1139)"])
    assert dated.readiness_band == 1


def test_a_high_score_alone_does_not_make_an_endpoint_dated():
    # A sound classical TLS 1.3 server scores 100 before any multiplier: 80 for the classical
    # key exchange and 20 for offering no post-quantum group. That is what bands 3 to 5 are
    # about. Band 1 needs something unapproved today.
    assert band("classical_only", 100, 100).readiness_band == 2


@pytest.mark.parametrize("criticality", ["low", "medium", "high"])
def test_criticality_does_not_move_the_band(criticality):
    # The bug: the same server was "Sound classical" in a CSV marked low and "Dated" in one
    # marked medium, because band 2 was a limit on the weighted score.
    finding = _scored(negotiated_group="x25519", tls_version="TLSv1.3",
                      cipher_suite="TLS_AES_256_GCM_SHA384", pq_status="not_supported",
                      criticality=criticality)
    assert finding.readiness_band == 2
    assert finding.readiness_band_name == "Sound classical"


@pytest.mark.parametrize(("version", "cipher"), [
    ("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),        # not the latest TLS
    ("TLSv1.3", "TLS_CHACHA20_POLY1305_SHA256"),                  # not AES-GCM
    ("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),           # neither
])
def test_something_unapproved_today_is_dated(version, cipher):
    finding = _scored(negotiated_group="x25519", tls_version=version, cipher_suite=cipher,
                      pq_status="not_supported")
    assert finding.readiness_band == 1


def test_aes_128_is_not_dated():
    # AES-128 is approved until 2030. Its finding, symmetric_not_approved_after_2030, must
    # not be mistaken for symmetric_not_approved by a prefix match.
    finding = band("classical_only", 100, 100, rule_findings=["symmetric_not_approved_after_2030"])
    assert finding.readiness_band == 2


def test_an_unapproved_ssh_algorithm_is_dated():
    finding = band("classical_only", 100, 100, service="ssh", algorithms={
        "key_exchange": [{"name": "curve25519-sha256", "classification": "NOT_APPROVED_AFTER_2030", "in_use": True}],
        "signature": [{"name": "ssh-rsa", "classification": "NOT_APPROVED", "in_use": False}],
    })
    assert finding.readiness_band == 1


@pytest.mark.parametrize(
    "failure",
    ["no_tls_offered", "null_or_export_cipher", "broken_stream_cipher", "weak_dh_parameters"],
)
def test_an_unprotected_endpoint_is_band_zero(failure):
    # Absent security, not low maturity. Scoring these above 0 would let a plaintext service
    # outrank a merely dated one.
    assert band("classical_only", 50, 10, validation_failures=[failure]).readiness_band == 0


def test_obsolete_protocol_is_band_zero_regardless_of_score():
    assert band("classical_only", 20, 20, obsolete_tls_only=True).readiness_band == 0


def test_an_unmeasured_endpoint_gets_no_band():
    result = band("unknown", None, None)
    assert result.readiness_band is None
    assert result.readiness_band_name is None


def test_a_domain_finding_gets_no_band():
    # SPF and DMARC say nothing about an endpoint's cryptographic posture.
    finding = HostFinding(target=Target(hostname="example.gov.au"), service="domain")
    finding.pq_readiness = "unknown"
    finding.authentication_score = 40
    Scorer().assign_readiness_band(finding)
    assert finding.readiness_band is None


def test_bands_never_invert_with_readiness():
    # A post-quantum endpoint must never band below a classical one with identical scores.
    hybrid = band("hybrid_transitional", 65, 100).readiness_band
    classical = band("classical_only", 65, 100).readiness_band
    assert hybrid >= classical


def test_every_band_is_defined_and_named():
    levels = Scorer().weights["readiness_band"]["levels"]
    assert sorted(levels) == [0, 1, 2, 3, 4, 5]
    for key, rules in levels.items():
        assert (rules or {}).get("name"), key
        assert (rules or {}).get("summary"), key


def test_the_band_does_not_claim_to_be_the_pqcmm():
    # The PQCMM rates a product on evidence a scan cannot see. Borrowing its level names
    # would imply a conformance claim this tool has no basis to make.
    names = {
        (rules or {}).get("name") for rules in Scorer().weights["readiness_band"]["levels"].values()
    }
    assert not names & {"Initial", "Foundational", "Advanced", "Managed", "Optimized"}


# --------------------------------------------------------------------------------------
# "PQ capable" means capable of a group the profile counts
# --------------------------------------------------------------------------------------

def test_a_rejected_post_quantum_group_is_not_a_capability():
    """ML-KEM-512 is post-quantum, and the ISM does not approve it. A server whose only
    post-quantum group is that one used to land in band 3, 'supports post-quantum but does
    not use it, usually one setting'. No setting on that server gets it to an approved key
    exchange."""
    result = band(
        "classical_only", 100, 60, groups_supported=["MLKEM512", "x25519"],
        rule_findings=["key_exchange_not_approved (ISM-0471)"],
    )
    assert (result.readiness_band, result.readiness_band_name) == (1, "Dated")


def test_a_rejected_post_quantum_group_alone_does_not_lift_a_sound_server():
    result = band("classical_only", 70, 60, groups_supported=["x25519"], pq_groups_supported=["MLKEM512"])
    assert (result.readiness_band, result.readiness_band_name) == (2, "Sound classical")


@pytest.mark.parametrize("group", ["X25519MLKEM768", "MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"])
def test_an_accepted_post_quantum_group_is_still_a_capability(group):
    result = band("classical_only", 70, 60, groups_supported=["x25519"], pq_groups_supported=[group])
    assert (result.readiness_band, result.readiness_band_name) == (3, "PQ capable")


def test_one_accepted_group_among_rejected_ones_is_enough():
    result = band("classical_only", 70, 60, pq_groups_supported=["MLKEM512", "X25519MLKEM768"])
    assert result.readiness_band == 3


def test_a_post_quantum_group_the_profile_does_not_know_is_not_a_capability():
    """Unknown is not accepted. It is reported for review, and never counted as a pass."""
    result = band("classical_only", 70, 60, pq_groups_supported=["X25519Kyber768Draft00"])
    assert result.readiness_band == 2
