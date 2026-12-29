import asyncio
import ssl
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from local_tls import against, make_identity

from pqc_scan import probes, profile, tls_probe
from pqc_scan.collectors import HostObservation, NativeTLSCollector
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
        "ed448",
        "ed25519",
    ]
    assert offered == [codes[name] for name in names]


def test_other_tls12_probes_offer_a_signature_for_every_kind_of_certificate():
    offered = _signature_algorithms_extension(tls_probe._client_hello("example.test", [0x0017], tls13=False))
    assert offered[:3] == [0x0403, 0x0804, 0x0401] and len(offered) == len(set(offered))
    assert set(offered) == set(tls_probe.DEEP_SIGNATURE_SCHEMES)       # those of TLS 1.3 alone are not offered


def test_the_tls13_hello_offers_a_signature_for_every_kind_of_certificate():
    offered = _signature_algorithms_extension(tls_probe._client_hello("example.test", [0x001D]))
    assert offered[:3] == [0x0403, 0x0804, 0x0401] and len(offered) == len(set(offered))
    assert set(tls_probe.DEEP_SIGNATURE_SCHEMES) < set(offered)
    assert {0x081A, 0x081B, 0x081C, 0x0904, 0x0905, 0x0906} < set(offered)


@pytest.mark.parametrize("make", [
    lambda: ec.generate_private_key(ec.SECP384R1()), lambda: ec.generate_private_key(ec.SECP521R1()),
    ed25519.Ed25519PrivateKey.generate, ed448.Ed448PrivateKey.generate,
], ids=["p384", "p521", "ed25519", "ed448"])
def test_a_tls13_server_with_one_certificate_is_measured_whatever_its_key(tmp_path, make):
    """The hello offered P-256 and RSA signatures only. This server then ended the handshake,
    and every group read as refused and the key exchange as not measured."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(*make_identity(tmp_path, make()))

    async def ask(port):
        collector = NativeTLSCollector(timeout=5, no_pq_probe=True, groups=["x25519", "secp256r1", "secp384r1"])
        return await collector.collect_tls(Target(hostname="127.0.0.1", port=port))

    found = against(context, ask)
    assert found.tls_version == "TLSv1.3" and len(found.pems) == 1
    assert found.negotiated_group not in ("unknown", None)
    assert {"x25519", "secp256r1", "secp384r1"} <= set(found.supported_groups)


def _tls12_server(folder, key, curve=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("DEFAULT")                             # old CBC suites among them,
    context.options &= ~ssl.OP_CIPHER_SERVER_PREFERENCE        # and it takes the client's first
    if curve:
        context.set_ecdh_curve(curve)
    context.load_cert_chain(*make_identity(folder, key))
    return context


def _collect(profile_name):
    async def ask(port):
        engine = RuleEngine(profile_name)
        collector = NativeTLSCollector(
            timeout=5, no_pq_probe=True, groups=engine.probe_groups(),
            signature_scheme_check=engine.check_on("tls.signature_scheme"),
        )
        target = Target(hostname="127.0.0.1", port=port)
        return await collector.collect_tls(target), await collector.accepts_version(target, "TLSv1.2")
    return ask


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
@pytest.mark.parametrize("make", [ed25519.Ed25519PrivateKey.generate, ed448.Ed448PrivateKey.generate], ids=["ed25519", "ed448"])
def test_a_tls12_server_with_an_eddsa_certificate_is_measured(tmp_path, name, make):
    """The handshake worked and the hello that reads the key exchange was refused."""
    found, takes_tls12 = against(_tls12_server(tmp_path, make()), _collect(name))
    assert (found.tls_version, len(found.pems)) == ("TLSv1.2", 1)
    assert found.negotiated_group in ("x25519", "secp256r1")
    assert found.errors == [] and found.validation_failures == ["self_signed"]
    assert takes_tls12 is True


def test_a_tls12_server_with_an_rsa_pss_certificate_is_measured(tmp_path):
    """The library cannot make such a key, so OpenSSL's command does."""
    certificate, key = tmp_path / "pss.pem", tmp_path / "pss.key"
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa-pss", "-pkeyopt", "rsa_keygen_bits:2048", "-nodes", "-days", "30",
             "-subj", "/CN=127.0.0.1", "-keyout", str(key), "-out", str(certificate)],
            check=True, capture_output=True, timeout=60,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate, key)
    except (OSError, subprocess.SubprocessError, ssl.SSLError):
        pytest.skip("no OpenSSL here that makes an RSA-PSS key")
    found, takes_tls12 = against(context, _collect("asd_ism"))
    assert (found.tls_version, found.negotiated_group, len(found.pems)) == ("TLSv1.2", "x25519", 1)
    assert takes_tls12 is True


@pytest.mark.parametrize("key, suite", [
    (rsa, suite) for suite in ("ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-CHACHA20-POLY1305", "ECDHE-RSA-AES256-SHA384",
                               "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA256")
] + [
    (ec, suite) for suite in ("ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-ECDSA-AES256-SHA384",
                              "ECDHE-ECDSA-AES256-CCM", "ECDHE-ECDSA-AES128-SHA256")
], ids=lambda value: value if isinstance(value, str) else "")
def test_a_tls12_server_with_one_suite_has_its_key_exchange_read(tmp_path, key, suite):
    """Four suites were offered, none of them AES-256-GCM: a common hardened server read as unknown."""
    made = rsa.generate_private_key(65537, 2048) if key is rsa else ec.generate_private_key(ec.SECP384R1())
    context = _tls12_server(tmp_path, made)
    context.set_ciphers(suite)

    async def ask(port):
        return await tls_probe.probe_negotiated("127.0.0.1", port, 5, profile_groups=RuleEngine("asd_ism").probe_groups())

    found = against(context, ask)
    assert (found.status, found.reason) == ("supported", "tls12_server_key_exchange")
    assert found.group in ("x25519", "secp256r1")


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
def test_a_scan_of_an_aes256_gcm_only_server_names_the_group(tmp_path, name):
    context = _tls12_server(tmp_path, ec.generate_private_key(ec.SECP384R1()))
    context.set_ciphers("ECDHE-ECDSA-AES256-GCM-SHA384")
    found, _ = against(context, _collect(name))
    assert found.cipher_suite == "ECDHE-ECDSA-AES256-GCM-SHA384" and found.negotiated_group in ("x25519", "secp256r1")
    assert found.key_exchange_not_observed is None and found.errors == []


BRAINPOOL = [ec.BrainpoolP256R1, ec.BrainpoolP384R1, ec.BrainpoolP512R1]


@pytest.mark.parametrize("name", ["asd_ism", "nca_ncs2"])
@pytest.mark.parametrize("curve", BRAINPOOL, ids=lambda curve: curve.name)
def test_a_tls12_server_with_a_brainpool_certificate_is_measured(tmp_path, name, curve):
    """OpenSSL offers no Brainpool curve on TLS 1.2, so the normal handshake is refused and the host
    was not measured at all."""
    found, takes_tls12 = against(_tls12_server(tmp_path, ec.generate_private_key(curve())), _collect(name))
    assert (found.tls_version, len(found.pems), found.obsolete_tls_only) == ("TLSv1.2", 1, False)
    assert found.cipher_suite == "ECDHE-ECDSA-AES256-GCM-SHA384"        # the strong one, not the first old one
    assert found.negotiated_group in ("x25519", "secp256r1")
    assert found.peer == "127.0.0.1" and takes_tls12 is True
    # This server has the curve for its certificate only, which the ssl module cannot ask for.
    assert found.validation_failures == [] and found.validation_not_observed == "failed"


@pytest.mark.parametrize("curve", BRAINPOOL, ids=lambda curve: curve.name)
def test_a_brainpool_key_exchange_on_tls12_is_named_and_the_certificate_is_validated(tmp_path, curve):
    server = _tls12_server(tmp_path, ec.generate_private_key(curve()), curve.name)
    found, _ = against(server, _collect("asd_ism"))
    assert found.negotiated_group == curve.name
    assert found.validation_failures == ["self_signed"] and found.validation_not_observed is None


def test_deep_reads_a_brainpool_server(tmp_path):
    async def scan(port):
        context = probes.ProbeContext(engine=RuleEngine("nca_ncs2"), timeout=5, enumerate_ciphers=True)
        return await probes.run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls"), context)

    found = against(_tls12_server(tmp_path, ec.generate_private_key(ec.BrainpoolP256R1())), scan)
    assert "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256" in found.observations["accepted_encrypt_then_mac"]
    assert "secp384r1" in found.observations["accepted_tls12_groups"]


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


# --------------------------------------------------------------------------------------
# Ed25519 and Ed448 handshake signatures (0.11.0)
# --------------------------------------------------------------------------------------

EDDSA = {"ed25519": ("NOT_ACCEPTED", "tls_signature_not_accepted"), "ed448": ("NOT_QUANTUM_SAFE", "tls_signature_not_post_quantum")}


def _judged(monkeypatch, pems, scheme, level, criticality="medium"):
    """One TLS 1.2 host through the probe and the scorer, with this signature read, or none."""
    observation = HostObservation(
        pems=pems, tls_version="TLSv1.2", cipher_suite="ECDHE-ECDSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
        tls_signature_scheme=scheme, tls_signature_scheme_status="observed" if scheme else "not_observed",
    )

    class FakeCollector:
        def __init__(self, **kwargs):
            self.pq_groups: list[str] = []

        async def collect_tls(self, target):
            return observation

        async def probe_pq_groups(self, *args):
            return [], "not_supported", []

    monkeypatch.setattr(probes, "NativeTLSCollector", FakeCollector)
    engine = RuleEngine("nca_ncs2")
    context = probes.ProbeContext(engine=engine)
    target = Target(hostname="x.example", port=443, protocol="tls", classification=level, criticality=criticality)
    finding = asyncio.run(probes.probe_tls(target, context))
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, context.certificates, engine)
    scorer.assign_readiness_band(finding)
    scorer.list_validation_failures(finding)
    return finding


def _numbers(finding):
    return finding.confidentiality_score, finding.authentication_score, finding.readiness_band


def _golden_chain(name):
    end = "-----END CERTIFICATE-----"
    text = (Path(__file__).parent / "golden" / "certs" / f"{name}.pem").read_text(encoding="ascii")
    return [part.strip() + "\n" + end for part in text.split(end) if part.strip()]


@pytest.mark.parametrize("criticality", ["low", "medium", "high"])
@pytest.mark.parametrize("level", ["basic", "advanced"])
@pytest.mark.parametrize("scheme", EDDSA)
@pytest.mark.parametrize("chain", ["own key", "ecdsa-p384-chain"])
def test_an_eddsa_handshake_signature_is_a_finding_and_moves_no_score_and_no_band(
    monkeypatch, tmp_path, chain, scheme, level, criticality,
):
    """The P-384 chain is a server with two certificates: there 20 points would show at once."""
    if chain == "own key":
        make = ed25519.Ed25519PrivateKey if scheme == "ed25519" else ed448.Ed448PrivateKey
        pems = [Path(make_identity(tmp_path, make.generate())[0]).read_text(encoding="ascii")]
    else:
        pems = _golden_chain(chain)
    before = _judged(monkeypatch, pems, None, level, criticality)
    after = _judged(monkeypatch, pems, scheme, level, criticality)
    judged, key = EDDSA[scheme]
    assert after.observations["tls_signature_scheme_classification"] == judged
    assert [line.split(" ")[0] for line in after.rule_findings if line.startswith("tls_signature")] == [key]
    assert any("tls_signature_scheme" in line and "not observed" in line for line in before.rule_findings)
    assert _numbers(after) == _numbers(before) and None not in _numbers(after)


def test_ed25519_moves_nothing_where_the_cap_does_not_hide_it(monkeypatch):
    pems = _golden_chain("ecdsa-p384-chain")
    found = _judged(monkeypatch, pems, "ed25519", "basic", "low")
    assert found.authentication_score < 80 and "tls_signature_not_accepted: ed25519 (+0)" in found.authentication_explanation


@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_the_other_signatures_not_accepted_keep_their_points(monkeypatch, level):
    pems = _golden_chain("ecdsa-p384-chain")
    before = _judged(monkeypatch, pems, None, level)
    after = _judged(monkeypatch, pems, "rsa_pkcs1_sha256", level)
    assert after.authentication_score == before.authentication_score + 20
    assert "validation failures ['tls_signature_not_accepted'] (+20)" in after.authentication_explanation


def test_points_for_a_scheme_nobody_names_stop_the_load():
    engine = RuleEngine("nca_ncs2")
    scoring = {**engine.scoring, "authentication": {**engine.scoring["authentication"], "tls_signature_points": {"ed25518": 0}}}
    assert ("scoring authentication.tls_signature_points.ed25518: not a scheme in common.yaml (tls12_signature_schemes)"
            in profile._semantic_problems(engine.rules, scoring))


@pytest.mark.parametrize("level", ["basic", "advanced"])
@pytest.mark.parametrize("scheme, make", [("ed25519", ed25519.Ed25519PrivateKey), ("ed448", ed448.Ed448PrivateKey)])
def test_a_real_eddsa_server_has_its_handshake_signature_read(tmp_path, level, scheme, make):
    """The signature probe offered neither, so the server refused it and the row read "not observed"."""
    async def scan(port):
        context = probes.ProbeContext(engine=RuleEngine("nca_ncs2"), timeout=5)
        return await probes.run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls", classification=level), context)

    found = against(_tls12_server(tmp_path, make.generate()), scan)
    assert found.observations["tls_signature_scheme_status"] == "observed"
    assert found.observations["tls_signature_scheme"] == scheme
    assert found.observations["tls_signature_scheme_classification"] == EDDSA[scheme][0]
    assert ("tls_signature_not_accepted" in found.validation_failures) == (scheme == "ed25519")


def test_the_ism_neither_asks_for_nor_judges_an_eddsa_signature(tmp_path):
    async def scan(port):
        context = probes.ProbeContext(engine=RuleEngine("asd_ism"), timeout=5)
        return await probes.run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls"), context)

    found = against(_tls12_server(tmp_path, ed25519.Ed25519PrivateKey.generate()), scan)
    assert not [key for key in found.observations if key.startswith("tls_signature")]
    assert "tls_signature_not_accepted" not in found.validation_failures


def test_the_advice_fits_an_ed25519_key():
    advice = RuleEngine("nca_ncs2").rules["remediation"]["findings"]["tls_signature_not_accepted"]
    assert "Ed25519" in advice["action"] and "Curve25519" in advice["why"]
    # No public CA signs an Ed448 key, so P-384 comes first and Ed448 only with a CA of one's own.
    assert advice["action"].index("P-384") < advice["action"].index("Ed448")
    assert "Ed448 only if your own CA" in advice["action"]


@pytest.mark.parametrize("level", ["basic", "advanced"])
@pytest.mark.parametrize("scheme, shown", [
    ("ed25519", "tls_signature_not_accepted (NCS2-2-4-1-7, NCS2-3-8): ed25519 (NCS2-2-4-3)"),
    ("rsa_pkcs1_sha256", "tls_signature_not_accepted (NCS2-2-4-1-7, NCS2-3-8): rsa_pkcs1_sha256"),
])
def test_a_signature_that_is_not_accepted_is_named_and_only_ed25519_cites_the_curves(monkeypatch, level, scheme, shown):
    found = _judged(monkeypatch, _golden_chain("ecdsa-p384-chain"), scheme, level)
    assert [line for line in found.rule_findings if line.startswith("tls_signature_not_accepted")] == [shown]
    # What the probe recorded keeps its bare key: scores, bands and `pqc verify` read it.
    assert found.validation_failures == ["tls_signature_not_accepted"]


def _trusted_chain(key):
    """A leaf with this key and the P-384 CA that signed it, with nothing else to find fault with."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    ca_key, now, made = ec.generate_private_key(ec.SECP384R1()), datetime.datetime.now(datetime.UTC), []
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    for name, owner, is_ca in (("x.example", key, False), ("Test CA", ca_key, True)):
        builder = (
            x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(ca_name).public_key(owner.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(owner.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(
                digital_signature=True, key_cert_sign=is_ca, crl_sign=is_ca, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False,
                decipher_only=False), critical=True)
            .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                [x509.UniformResourceIdentifier("http://x.example/ca.crl")], None, None, None)]), critical=False)
        )
        if not is_ca:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        made.append(builder.sign(ca_key, hashes.SHA384()).public_bytes(serialization.Encoding.PEM).decode("ascii"))
    return made


@pytest.mark.parametrize("make, scheme, moves", [
    (ed25519.Ed25519PrivateKey, "ed25519", {("advanced", "low"): (100, 91)}),
    (ed448.Ed448PrivateKey, "ed448", {
        ("advanced", "low"): (35, 21), ("advanced", "medium"): (50, 30), ("advanced", "high"): (65, 39)}),
])
def test_what_moves_for_a_server_with_two_keys_that_prefers_eddsa(monkeypatch, make, scheme, moves):
    """The changelog's numbers. Before 0.11.0 the signature probe offered no EdDSA, so such a server
    answered it with its other key: here P-256, whose SHA-256 signature adds 20 points at advanced."""
    pems, seen = _trusted_chain(make.generate()), {}
    for level in ("basic", "advanced"):
        for criticality in ("low", "medium", "high"):
            before = _judged(monkeypatch, pems, "ecdsa_secp256r1_sha256", level, criticality)
            after = _judged(monkeypatch, pems, scheme, level, criticality)
            assert after.readiness_band == before.readiness_band is not None
            assert after.confidentiality_score == before.confidentiality_score
            if after.authentication_score != before.authentication_score:
                seen[level, criticality] = (before.authentication_score, after.authentication_score)
    assert seen == moves


@pytest.mark.parametrize("code", [0x0807, 0x0808])
def test_a_malformed_eddsa_signature_is_never_read_as_one(code):
    whole = _ecdhe_server_key_exchange(code)
    assert tls_probe._tls12_server_key_exchange_signature(whole, "ecdhe") == code
    for body in (*(whole[:size] for size in range(len(whole))), whole + b"x"):
        with pytest.raises(ValueError):
            tls_probe._tls12_server_key_exchange_signature(body, "ecdhe")
