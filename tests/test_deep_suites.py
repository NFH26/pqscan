"""--deep: the suites it offers one at a time, its deadline, and encrypt-then-MAC for each CBC
suite a server accepts.

The servers are real TLS servers or scripted ones on 127.0.0.1. Nothing leaves the machine.
"""
import asyncio
import datetime
import logging
import ssl
import struct

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from local_tls import against, make_identity, scripted

from pqc_scan import probes, profile, tls_probe
from pqc_scan.models import HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.scoring import Scorer

NO_ENCRYPT_THEN_MAC = 0x00080000               # SSL_OP_NO_ENCRYPT_THEN_MAC; ssl has no name for it
CBC_SHA256 = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
CBC_SHA384 = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"


@pytest.fixture(autouse=True)
def _quiet():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


@pytest.fixture(scope="module")
def rsa_identity(tmp_path_factory) -> tuple[str, str]:
    return make_identity(tmp_path_factory.mktemp("deep-rsa"))


@pytest.fixture(scope="module")
def ecdsa_identity(tmp_path_factory) -> tuple[str, str]:
    """A self-signed P-384 certificate: a server with it takes none of the RSA suites."""
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA384())
    )
    folder = tmp_path_factory.mktemp("deep-ecdsa")
    (folder / "cert.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    return str(folder / "cert.pem"), str(folder / "key.pem")


def _server(identity, ciphers: str, encrypt_then_mac: bool = True) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(f"{ciphers}:@SECLEVEL=0")
    context.load_cert_chain(*identity)
    if not encrypt_then_mac:
        context.options |= NO_ENCRYPT_THEN_MAC
    return context


def _offer_all(**kwargs):
    async def go(port):
        return await tls_probe.enumerate_cipher_suites(
            "127.0.0.1", port, timeout=kwargs.pop("timeout", 2.0), suites=tls_probe.DEEP_CIPHER_SUITES,
            signature_schemes=tls_probe.DEEP_SIGNATURE_SCHEMES, **kwargs,
        )
    return go


def _named(finding, key: str) -> list[str]:
    return [item for item in finding.rule_findings if item.startswith(key)]


# --------------------------------------------------------------------------------------
# What is offered
# --------------------------------------------------------------------------------------

def test_deep_offers_the_legacy_suites_first_and_then_the_rest():
    deep = list(tls_probe.DEEP_CIPHER_SUITES.items())
    assert len(tls_probe.LEGACY_CIPHER_SUITES) == 24
    assert deep[:24] == list(tls_probe.LEGACY_CIPHER_SUITES.items())
    assert deep[24:] == list(tls_probe.DEEP_EXTRA_SUITES.items())
    assert not set(tls_probe.LEGACY_CIPHER_SUITES) & set(tls_probe.DEEP_EXTRA_SUITES)
    assert len(set(tls_probe.DEEP_CIPHER_SUITES.values())) == len(tls_probe.DEEP_CIPHER_SUITES)


@pytest.mark.parametrize(("code", "name"), list(tls_probe.DEEP_EXTRA_SUITES.items()))
def test_each_added_suite_has_its_iana_codepoint(code, name):
    # The profiles judge a suite by its IANA name, so every name must be one they know, and
    # where this machine's OpenSSL has the suite, its codepoint must be OpenSSL's too.
    assert profile.suite_iana_name(name) == name
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    by_code = {int(item["id"]) & 0xFFFF: item["name"] for item in context.get_ciphers()}
    if code in by_code:
        assert profile.suite_iana_name(by_code[code]) == name


@pytest.mark.parametrize("name", [
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
])
def test_the_suites_the_review_named_are_offered(name):
    assert name in tls_probe.DEEP_CIPHER_SUITES.values()


def _schemes(hello: bytes) -> list[int]:
    marker = hello.index(struct.pack(">H", 13), 44)      # the signature_algorithms extension
    length = int.from_bytes(hello[marker + 4:marker + 6], "big")
    return [int.from_bytes(hello[marker + 6 + i:marker + 8 + i], "big") for i in range(0, length, 2)]


def test_the_legacy_hello_sends_what_it_always_sent():
    # The fallback probe and the version probe offer the legacy list; --deep must not change them.
    hello = tls_probe._legacy_client_hello("x.example")
    assert _schemes(hello) == [0x0401, 0x0501, 0x0601, 0x0403, 0x0201, 0x0202]
    offered = int.from_bytes(hello[44:46], "big")
    assert [int.from_bytes(hello[46 + i:48 + i], "big") for i in range(0, offered, 2)] == list(
        tls_probe.LEGACY_CIPHER_SUITES
    )


def test_the_deep_hello_also_offers_ecdsa_p384_p521_and_pss():
    hello = tls_probe._legacy_client_hello("x.example", only=[0xC024], signature_schemes=tls_probe.DEEP_SIGNATURE_SCHEMES)
    assert {0x0503, 0x0603, 0x0804, 0x0805, 0x0806} <= set(_schemes(hello))


# --------------------------------------------------------------------------------------
# The deadline and the silent offers
# --------------------------------------------------------------------------------------

def test_after_three_silent_offers_the_rest_are_unanswered_and_not_asked():
    (accepted, refused, unanswered), seen = scripted(["silent"], _offer_all(timeout=0.3))
    assert (accepted, refused) == ([], [])
    assert unanswered == list(tls_probe.DEEP_CIPHER_SUITES.values())
    assert len(seen) == tls_probe.SILENT_OFFERS_LIMIT


def test_an_answer_between_silent_offers_starts_the_count_again():
    steps = ["silent", "silent", "alert", "silent", "silent", "suite:0005", "silent"]
    (accepted, refused, unanswered), seen = scripted(steps, _offer_all(timeout=0.3))
    names = list(tls_probe.DEEP_CIPHER_SUITES.values())
    # The sixth offer is answered with another suite (0x0005): a refusal, and an answer.
    assert refused == [names[2], names[5]] and accepted == []
    assert len(seen) == 9 and len(unanswered) == len(names) - 2


def test_the_deadline_stops_the_offers_and_leaves_the_rest_unanswered():
    async def go(port):
        loop = asyncio.get_running_loop()
        started = loop.time()
        result = await tls_probe.enumerate_cipher_suites(
            "127.0.0.1", port, timeout=0.4, suites=tls_probe.DEEP_CIPHER_SUITES, deadline=1.0, silent_limit=99,
        )
        return result, loop.time() - started

    ((accepted, refused, unanswered), took), seen = scripted(["silent"], go)
    assert took < 1.5 and len(seen) == 3
    assert (accepted, refused) == ([], []) and len(unanswered) == len(tls_probe.DEEP_CIPHER_SUITES)


@pytest.mark.parametrize("step", ["half", "reset", "close", "suite:1301"])
def test_an_answer_that_is_broken_or_for_another_suite_is_never_an_acceptance(step):
    (accepted, refused, unanswered), _ = scripted([step], _offer_all(timeout=0.5))
    assert accepted == [] and unanswered == []
    assert refused == list(tls_probe.DEEP_CIPHER_SUITES.values())


def test_the_deep_offers_keep_inside_what_is_left_of_the_host_budget(rsa_identity, monkeypatch):
    asked = {}

    async def spy(*args, **kwargs):
        asked.update(kwargs)
        return [], [], []

    monkeypatch.setattr(probes, "enumerate_cipher_suites", spy)

    async def go(port):
        context = ProbeContext(engine=RuleEngine("asd_ism"), timeout=1.0, enumerate_ciphers=True,
                               host_budget_multiplier=4.0)
        return await run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls"), context)

    finding = against(_server(rsa_identity, "ECDHE-RSA-AES256-GCM-SHA384"), go)
    assert finding.not_testable_reason is None
    assert asked["suites"] is tls_probe.DEEP_CIPHER_SUITES
    assert 0 < asked["deadline"] <= 4.0 - 1.0              # inside the budget, a second spare
    assert asked["deadline"] <= tls_probe.SUITE_PROBES_TIMEOUTS * 1.0


# --------------------------------------------------------------------------------------
# Real servers
# --------------------------------------------------------------------------------------

ECDSA_ONLY = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-CHACHA20-POLY1305"


def test_an_ecdsa_only_server_is_seen_to_accept_its_cbc_and_chacha20_suites(ecdsa_identity):
    (accepted, _, unanswered) = against(_server(ecdsa_identity, ECDSA_ONLY), _offer_all())
    assert unanswered == []
    assert sorted(accepted) == sorted([
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    ])


def _judged(name: str, accepted: list[str], level: str | None = None, **observations) -> HostFinding:
    engine = RuleEngine(name)
    finding = HostFinding(
        target=Target(hostname="x.example", classification=level), service="tls", tls_version="TLSv1.2",
        cipher_suite="ECDHE-ECDSA-AES256-GCM-SHA384", negotiated_group="secp384r1", pq_status="not_supported",
        accepted_cipher_suites=accepted, observations=observations,
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def test_the_ism_now_finds_what_an_ecdsa_only_server_accepts():
    finding = _judged("asd_ism", [
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    ])
    assert _named(finding, "accepted_cipher_not_aes_gcm") == [
        "accepted_cipher_not_aes_gcm (ISM-1369): TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"
    ]
    # ChaCha20 is not an ASD-approved cipher (ISM-0471).
    assert _named(finding, "unapproved_cipher_accepted") == ["unapproved_cipher_accepted (ISM-0471): 1 suite(s)"]
    assert finding.readiness_band != 2


def test_ncs2_takes_ecdhe_chacha20_and_bars_dhe():
    finding = _judged("nca_ncs2", [
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    ])
    barred = RuleEngine("nca_ncs2").barred_accepted_suites(finding)
    assert barred == {"unapproved_cipher_accepted": ["TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"]}


# --------------------------------------------------------------------------------------
# Encrypt-then-MAC for each accepted CBC suite
# --------------------------------------------------------------------------------------

RSA_GCM_AND_CBC = "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384"


def _deep_scan(level: str | None = None):
    async def go(port):
        engine = RuleEngine("nca_ncs2")
        context = ProbeContext(engine=engine, timeout=5.0, enumerate_ciphers=True)
        finding = await run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls", classification=level), context)
        scorer = Scorer(engine)
        scorer.calculate_scores(finding, context.certificates, engine)
        scorer.assign_readiness_band(finding)
        return finding
    return go


def test_an_accepted_cbc_suite_without_encrypt_then_mac_is_a_finding_at_basic(rsa_identity):
    finding = against(_server(rsa_identity, RSA_GCM_AND_CBC, encrypt_then_mac=False), _deep_scan())
    assert not profile.suite_uses_cbc(finding.cipher_suite)
    assert finding.observations["accepted_encrypt_then_mac"] == {CBC_SHA256: False, CBC_SHA384: False}
    assert _named(finding, "accepted_cbc_without_encrypt_then_mac") == [
        f"accepted_cbc_without_encrypt_then_mac (NCS2-4-3-3): {CBC_SHA256}, {CBC_SHA384}"
    ]


def test_an_accepted_cbc_suite_with_encrypt_then_mac_is_clean_on_this_point(rsa_identity):
    finding = against(_server(rsa_identity, RSA_GCM_AND_CBC), _deep_scan())
    assert finding.observations["accepted_encrypt_then_mac"] == {CBC_SHA256: True, CBC_SHA384: True}
    assert _named(finding, "accepted_cbc_without_encrypt_then_mac") == []
    assert not any(item.startswith("encrypt_then_mac") for item in finding.rule_findings)


def test_at_advanced_no_cbc_suite_is_listed_so_none_is_asked_about(rsa_identity):
    finding = against(_server(rsa_identity, RSA_GCM_AND_CBC, encrypt_then_mac=False), _deep_scan("advanced"))
    assert "accepted_encrypt_then_mac" not in finding.observations
    assert _named(finding, "unapproved_cipher_accepted")          # the CBC suites are barred instead


def test_a_question_with_no_answer_is_not_observed_and_costs_nothing():
    answered = _judged("nca_ncs2", [CBC_SHA256], accepted_encrypt_then_mac={CBC_SHA256: True})
    unheard = _judged("nca_ncs2", [CBC_SHA256], accepted_encrypt_then_mac={CBC_SHA256: None})
    assert _named(unheard, "encrypt_then_mac") == [
        f"encrypt_then_mac (NCS2-4-3-3) (not observed: the question for {CBC_SHA256} got no answer)"
    ]
    assert _named(unheard, "accepted_cbc_without_encrypt_then_mac") == []
    assert (unheard.confidentiality_score, unheard.readiness_band) == (
        answered.confidentiality_score, answered.readiness_band
    )


def test_refused_carries_the_points_of_the_picked_suite_finding():
    refused = _judged("nca_ncs2", [CBC_SHA256], accepted_encrypt_then_mac={CBC_SHA256: False})
    weights = RuleEngine("nca_ncs2").scoring["confidentiality"]["protocol"]
    assert weights["accepted_cbc_without_encrypt_then_mac"] == weights["cbc_without_encrypt_then_mac"] == 40
    assert f"accepted_cbc_without_encrypt_then_mac (NCS2-4-3-3): {CBC_SHA256} (+40)" in refused.confidentiality_explanation


def test_the_ism_does_not_have_the_rule_and_reports_nothing():
    finding = _judged("asd_ism", [CBC_SHA256], accepted_encrypt_then_mac={CBC_SHA256: False})
    assert not any("encrypt_then_mac" in item for item in finding.rule_findings)


def test_a_question_asked_with_no_time_left_is_not_asked():
    from pqc_scan.collectors import NativeTLSCollector

    async def go():
        return await NativeTLSCollector(timeout=1.0).encrypt_then_mac(Target(hostname="127.0.0.1", port=1), CBC_SHA256, timeout=0)

    assert asyncio.run(go()) is None
