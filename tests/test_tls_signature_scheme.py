import asyncio
from pathlib import Path

import pytest

from pqc_scan import probes, profile, tls_probe
from pqc_scan.collectors import HostObservation
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import _tls_signature_scheme_result
from pqc_scan.reporters import Reporter
from pqc_scan.scoring import Scorer


def _signature_algorithms_extension(hello: bytes) -> list[int]:
    position = 5 + 4 + 2 + 32
    session_length = hello[position]
    position += 1 + session_length
    cipher_length = int.from_bytes(hello[position:position + 2], "big")
    position += 2 + cipher_length
    compression_length = hello[position]
    position += 1 + compression_length
    extensions_length = int.from_bytes(hello[position:position + 2], "big")
    position += 2
    end = position + extensions_length
    while position + 4 <= end:
        extension_type = int.from_bytes(hello[position:position + 2], "big")
        extension_length = int.from_bytes(hello[position + 2:position + 4], "big")
        position += 4
        extension = hello[position:position + extension_length]
        position += extension_length
        if extension_type == 13:
            length = int.from_bytes(extension[:2], "big")
            return [
                int.from_bytes(extension[index:index + 2], "big")
                for index in range(2, 2 + length, 2)
            ]
    raise AssertionError("ClientHello has no signature_algorithms extension")


def _ecdhe_server_key_exchange(scheme: int) -> bytes:
    return b"\x03\x00\x17\x01\x04" + scheme.to_bytes(2, "big") + b"\x00\x01x"


def _dhe_server_key_exchange(scheme: int) -> bytes:
    params = b"\x00\x01p\x00\x01g\x00\x01y"
    return params + scheme.to_bytes(2, "big") + b"\x00\x01x"


def test_tls12_client_hello_offers_rsa_pss_pkcs1_and_ecdsa():
    signature_schemes = profile.tls12_signature_scheme_offer()
    offered = _signature_algorithms_extension(tls_probe._client_hello(
        "example.test", [0x0017], tls13=False, signature_schemes=signature_schemes,
    ))
    codes = profile.tls12_signature_scheme_codepoints()
    names = profile.common()["tls12_signature_scheme_offer"]
    assert names == [
        "ecdsa_secp521r1_sha512",
        "rsa_pss_rsae_sha512",
        "ecdsa_secp384r1_sha384",
        "rsa_pss_rsae_sha384",
        "rsa_pss_pss_sha512",
        "ecdsa_secp256r1_sha256",
        "rsa_pss_rsae_sha256",
        "rsa_pss_pss_sha384",
        "rsa_pss_pss_sha256",
        "rsa_pkcs1_sha512",
        "rsa_pkcs1_sha384",
        "rsa_pkcs1_sha256",
        "rsa_pkcs1_sha1",
    ]
    assert offered == [codes[name] for name in names]


def test_other_tls12_probes_keep_the_existing_signature_offer():
    offered = _signature_algorithms_extension(tls_probe._client_hello("example.test", [0x0017], tls13=False))
    assert offered == [0x0403, 0x0804, 0x0401]


@pytest.mark.parametrize("kind", ["ecdhe", "dhe"])
def test_tls12_server_key_exchange_signature_is_read(kind):
    parser = tls_probe._tls12_server_key_exchange_signature
    body = _ecdhe_server_key_exchange(0x0804) if kind == "ecdhe" else _dhe_server_key_exchange(0x0804)
    assert parser(body, kind) == 0x0804


def test_malformed_tls12_server_key_exchange_signature_is_not_accepted_as_observed():
    body = _ecdhe_server_key_exchange(0x0804)[:-1]
    with pytest.raises(ValueError, match="malformed_tls12_signature"):
        tls_probe._tls12_server_key_exchange_signature(body, "ecdhe")


def test_ncs2_signature_schemes_follow_hash_and_level_rules():
    engine = RuleEngine("nca_ncs2")
    assert engine.classify_tls_signature_scheme("rsa_pkcs1_sha256") == "NOT_ACCEPTED"
    assert engine.classify_tls_signature_scheme("rsa_pss_rsae_sha256") == "NOT_QUANTUM_SAFE"
    assert engine.classify_tls_signature_scheme("ecdsa_secp256r1_sha256") == "NOT_QUANTUM_SAFE"
    advanced = engine.at("advanced")
    assert advanced.classify_tls_signature_scheme("ecdsa_secp256r1_sha256") == "NOT_ACCEPTED"
    assert advanced.classify_tls_signature_scheme("rsa_pss_rsae_sha256") == "NOT_ACCEPTED"
    assert advanced.classify_tls_signature_scheme("ecdsa_secp384r1_sha384") == "NOT_QUANTUM_SAFE"
    assert advanced.classify_tls_signature_scheme("rsa_pss_rsae_sha384") == "NOT_QUANTUM_SAFE"


def test_basic_accepts_ecdsa_sha256_with_a_p384_certificate(monkeypatch):
    end = "-----END CERTIFICATE-----"
    certificate = (
        Path(__file__).parent / "golden" / "certs" / "ecdsa-p384-sha256-chain.pem"
    ).read_text(encoding="ascii").split(end)[0] + end
    observation = HostObservation(
        pems=[certificate],
        tls_version="TLSv1.2",
        cipher_suite="TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        negotiated_group="secp384r1",
        tls_signature_scheme="ecdsa_secp256r1_sha256",
        tls_signature_scheme_status="observed",
    )

    class FakeCollector:
        def __init__(self, **kwargs):
            self.pq_groups: list[str] = []

        async def collect_tls(self, target):
            return observation

        async def probe_pq_groups(self, *args):
            return [], "not_supported", []

    monkeypatch.setattr(probes, "NativeTLSCollector", FakeCollector)
    context = probes.ProbeContext(engine=RuleEngine("nca_ncs2"))
    finding = asyncio.run(probes.probe_tls(
        Target(hostname="p384.example", port=443, protocol="tls", classification="basic"),
        context,
    ))

    assert next(iter(context.certificates.values())).pub_key_curve == "secp384r1"
    assert finding.observations["tls_signature_scheme_classification"] == "NOT_QUANTUM_SAFE"
    assert "tls_signature_not_accepted" not in finding.validation_failures


def test_unanswered_signature_probe_is_not_observed_and_counts_as_partial_auth():
    engine = RuleEngine("nca_ncs2")
    details, findings, failures = _tls_signature_scheme_result(
        HostObservation(
            tls_signature_scheme_status="not_observed",
            tls_signature_scheme_reason="the signature probe timed out",
        ),
        engine,
    )
    assert details["tls_signature_scheme_status"] == "not_observed"
    assert findings == [
        "tls_signature_scheme (NCS2-2-4-1-7, NCS2-3-8) "
        "(not observed: the signature probe timed out)"
    ]
    assert failures == []
    assert profile.partly_observed(["tls_signature_scheme"], "authentication")
    assert not profile.partly_observed(["tls_signature_scheme"], "confidentiality")


def test_static_rsa_signature_status_is_not_a_not_observed_check():
    engine = RuleEngine("nca_ncs2")
    details, findings, failures = _tls_signature_scheme_result(
        HostObservation(tls_signature_scheme_status="not_applicable"),
        engine,
    )
    assert details["tls_signature_scheme_status"] == "not_applicable"
    assert findings == []
    assert failures == []
    assert not profile.partly_observed([], "authentication")


def test_tls13_signature_does_not_create_a_per_row_observation_or_partial_auth():
    engine = RuleEngine("nca_ncs2")
    assert "NCS2-2-4-1-7" not in engine.rules["not_observable"]
    details, findings, failures = _tls_signature_scheme_result(HostObservation(), engine)
    assert details == {} and findings == [] and failures == []
    assert not profile.partly_observed([], "authentication")
    row = HostFinding(
        target=Target(hostname="tls13.example"), service="tls",
        tls_version="TLSv1.3", authentication_score=0,
    )
    reporter = Reporter([row], {}, "nca_ncs2", engine=engine)
    assert reporter._score_is_ready(row, "authentication")
    assert reporter._observed_scores("authentication") == ([0], 0)


def test_ism_does_not_assess_tls12_signature_schemes():
    assert RuleEngine("asd_ism").rules["checks"]["tls.signature_scheme"] == "not_in_standard"


def test_rsa_pkcs1_handshake_signature_is_a_validation_failure():
    engine = RuleEngine("nca_ncs2")
    details, findings, failures = _tls_signature_scheme_result(
        HostObservation(
            tls_signature_scheme="rsa_pkcs1_sha256",
            tls_signature_scheme_status="observed",
        ),
        engine,
    )
    assert details["tls_signature_scheme_classification"] == "NOT_ACCEPTED"
    assert findings == []
    assert failures == ["tls_signature_not_accepted"]


def test_ecdsa_sha256_handshake_signature_is_accepted_at_basic_and_rejected_at_advanced():
    details, findings, failures = _tls_signature_scheme_result(
        HostObservation(
            tls_signature_scheme="ecdsa_secp256r1_sha256",
            tls_signature_scheme_status="observed",
        ),
        RuleEngine("nca_ncs2"),
    )
    assert details["tls_signature_scheme_classification"] == "NOT_QUANTUM_SAFE"
    assert findings == []
    assert failures == []

    details, findings, failures = _tls_signature_scheme_result(
        HostObservation(
            tls_signature_scheme="ecdsa_secp256r1_sha256",
            tls_signature_scheme_status="observed",
        ),
        RuleEngine("nca_ncs2").at("advanced"),
    )
    assert details["tls_signature_scheme_classification"] == "NOT_ACCEPTED"
    assert findings == []
    assert failures == ["tls_signature_not_accepted"]


def test_advanced_accepts_sha384_ecdsa_and_rejects_sha256_pss():
    advanced = RuleEngine("nca_ncs2").at("advanced")
    for scheme in ("ecdsa_secp384r1_sha384", "rsa_pss_rsae_sha384"):
        details, findings, failures = _tls_signature_scheme_result(
            HostObservation(tls_signature_scheme=scheme, tls_signature_scheme_status="observed"),
            advanced,
        )
        assert details["tls_signature_scheme_classification"] == "NOT_QUANTUM_SAFE"
        assert findings == [] and failures == []
    details, findings, failures = _tls_signature_scheme_result(
        HostObservation(
            tls_signature_scheme="rsa_pss_rsae_sha256",
            tls_signature_scheme_status="observed",
        ),
        advanced,
    )
    assert details["tls_signature_scheme_classification"] == "NOT_ACCEPTED"
    assert findings == [] and failures == ["tls_signature_not_accepted"]


def test_static_rsa_suite_has_no_server_key_exchange_signature():
    assert profile.suite_key_exchange("AES256-GCM-SHA384", "TLSv1.2") == ("rsa_key_transport", "rsa_kx")


@pytest.mark.parametrize("level", ["basic", "advanced"])
@pytest.mark.parametrize("scheme", profile.common()["tls12_signature_schemes"])
def test_a_classical_handshake_signature_is_named_and_costs_nothing(level, scheme):
    """NCS2-4-1-2: no TLS 1.2 signature is quantum-safe. It is said, and moves nothing."""
    engine = RuleEngine("nca_ncs2")
    judged = engine.at(level).classify_tls_signature_scheme(scheme)
    assert judged in ("NOT_QUANTUM_SAFE", "NOT_ACCEPTED")

    def row(**seen):
        finding = HostFinding(
            target=Target(hostname="x.example", classification=level), tls_version="TLSv1.2",
            cipher_suite="ECDHE-RSA-AES256-GCM-SHA384", negotiated_group="secp384r1", pq_status="not_supported",
            observations=seen,
        )
        scorer = Scorer(engine)
        scorer.calculate_scores(finding, {}, engine)
        scorer.assign_readiness_band(finding)
        return finding, scorer

    bare, _ = row()
    found, scorer = row(tls_signature_scheme=scheme, tls_signature_scheme_classification=judged)
    lines = [line for line in found.rule_findings if line.startswith("tls_signature_not_post_quantum")]
    assert lines == ([f"tls_signature_not_post_quantum (NCS2-4-1-2, NCS2-2-5): {scheme}"] if judged == "NOT_QUANTUM_SAFE" else [])
    assert (found.confidentiality_score, found.authentication_score, found.readiness_band) == (
        bare.confidentiality_score, bare.authentication_score, bare.readiness_band)
    assert "tls_signature_not_post_quantum" not in scorer.breaches(found)
