"""The NCA NCS-2:2026 profile: what it says about endpoints whose answer is known.

These are tests of the rule files, not of the engine. Each expectation names the section of the
standard behind it.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from pqc_scan import profile as rule_files
from pqc_scan import schema
from pqc_scan.checks import check_coverage_doc_is_complete, check_references, check_rule_files
from pqc_scan.models import CertificateData, HostFinding, Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.remediation import actions_for
from pqc_scan.scoring import Scorer
from pqc_scan.selftest import allowed_endpoints, load_cases

NAME = "nca_ncs2"
ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "pqc_scan" / "rules"
TLS13 = {"tls_version": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384"}
TLS12 = {"tls_version": "TLSv1.2", "cipher_suite": "ECDHE-RSA-AES256-GCM-SHA384"}
# Findings by class (R20, docs/requests/nca.md), with the section each one must cite.
BY_CLASS = {
    "key_exchange_not_paired": "NCS2-2-5-2",
    "key_exchange_below_level": "NCS2-2-5-4-2",
    "certificate_key_not_paired": "NCS2-2-5-2",
    "ca_signature_not_post_quantum": "NCS2-5-1-7",
    "ca_signature_not_pss": "NCS2-2-4-1-7",
    "ca_signature_not_paired": "NCS2-2-5-2",
    "ssh_separate_mac_offered": "NCS2-4-5-4",
}


@pytest.fixture(scope="module")
def engine() -> RuleEngine:
    return RuleEngine(NAME)


def _judge(engine: RuleEngine, level: str = "basic", certificate: dict | None = None, **observed) -> HostFinding:
    observed.setdefault("service", "tls")
    finding = HostFinding(target=Target(hostname="x.example", port=443, classification=level), **observed)
    known = {}
    if certificate:
        known["a" * 64] = CertificateData(
            fingerprint_sha256="a" * 64, subject_cn="x.example", issuer="CN=CA", usages=[],
            sig_classification=engine.classify_signature(certificate["sig_algo"]), **certificate,
        )
        # Listed twice, so the scorer sees a chain and not a lone certificate.
        finding.certificate_fingerprints = ["a" * 64] * 2
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, known, engine)
    scorer.list_validation_failures(finding)
    scorer.assign_readiness_band(finding)
    return finding


def _tls(engine: RuleEngine, group: str, level: str = "basic", accepts: str | None = None, **observed) -> HostFinding:
    observed = {**TLS13, **observed}
    if accepts:
        observed |= {"groups_supported": [accepts, group], "best_supported_group": accepts}
    status = "supported" if rule_files.is_post_quantum(group) else "not_supported"
    return _judge(engine, level, negotiated_group=group, pq_status=status, **observed)


@pytest.mark.parametrize("group", [
    "brainpoolP384r1",
    "brainpoolP512r1",
    "brainpoolP384r1tls13",
    "brainpoolP512r1tls13",
])
def test_brainpool_tls_groups_are_not_quantum_safe_at_basic(engine, group):
    assert engine.at("basic").classify_key_exchange(group) == "NOT_QUANTUM_SAFE"


@pytest.mark.parametrize("group", ["brainpoolP384r1", "brainpoolP384r1tls13"])
def test_brainpool_p384_tls_groups_are_not_accepted_at_advanced(engine, group):
    assert engine.at("advanced").classify_key_exchange(group) == "NOT_ACCEPTED"


@pytest.mark.parametrize("group", ["brainpoolP512r1", "brainpoolP512r1tls13"])
def test_brainpool_p512_tls_groups_remain_not_quantum_safe_at_advanced(engine, group):
    assert engine.at("advanced").classify_key_exchange(group) == "NOT_QUANTUM_SAFE"


def test_secp384r1_remains_not_quantum_safe_at_advanced(engine):
    assert engine.at("advanced").classify_key_exchange("secp384r1") == "NOT_QUANTUM_SAFE"


def _keys_besides_the_ca_signature(finding: HostFinding) -> set[str]:
    """Every certificate signed with RSA or ECDSA raises ca_signature_not_post_quantum (5-1-7).
    Tests about something else leave it out."""
    return _keys(finding) - {"ca_signature_not_post_quantum"}


def _keys(finding: HostFinding) -> set[str]:
    """The findings of a host, without the "not observed" notes (a role the server did not
    send, an encrypt-then-MAC question with no answer)."""
    return {
        re.split(r"[\s:(]", item, maxsplit=1)[0] for item in finding.rule_findings if "(not observed" not in item
    }


# --- The files ------------------------------------------------------------------------------


def test_every_citation_is_a_section_of_the_standard():
    result = check_references(NAME)
    assert result.ok, result.detail


def test_the_eight_open_points_are_each_marked_once():
    result = check_rule_files(NAME)
    assert result.ok, result.detail
    text = (RULES / f"{NAME}.yaml").read_text(encoding="utf-8")
    assert sorted(re.findall(r"verify: open point (\d)", text)) == list("12345678")
    # The other four are not open points: R9's reading of DS digests and NSEC3 hashes, and
    # R18's three readings of the HPKE tables.
    assert len(re.findall(r"verify: the standard does not name DS or NSEC3", text)) == 1
    assert len(re.findall(r"verify: a classical DHKEM is accepted, as TLS accepts", text)) == 1
    assert len(re.findall(r"verify: the KDF follows the hash table of NCS2-2-3", text)) == 1
    assert len(re.findall(r"verify: SHAKE128, SHAKE256 and TurboSHAKE", text)) == 1
    # R7: whose key NCS2-5-1-10 means, and the strengths, which are NIST's.
    assert len(re.findall(r"verify: NCS2-5-1-10 does not say whose key", text)) == 1
    # The strengths NCS2-6-2-3-6 is judged by, and that a CA's signature is what it means.
    assert len(re.findall(r"verify: NCS2-6-2-3-6 asks that a mechanism", text)) == 1
    # A certificate has to name a CRL or an OCSP responder to be checked by one.
    assert len(re.findall(r"verify: NCS2-6-2-6-2 asks whoever relies", text)) == 1
    assert result.detail.startswith("15 entries")


def test_the_coverage_page_lists_every_section_of_the_standard():
    result = check_coverage_doc_is_complete(NAME)
    assert result.ok, result.detail
    pattern, sections, _, _ = rule_files.reference_list(RuleEngine(NAME).rules["profile"])
    page = (ROOT / "docs" / "ncs2-coverage.md").read_text(encoding="utf-8")
    assert set(pattern.findall(page)) == set(sections)


def test_the_section_list_has_no_gaps():
    _, sections, _, _ = rule_files.reference_list(RuleEngine(NAME).rules["profile"])
    numbers = {tuple(int(part) for part in name.split("-")[1:]) for name in sections}
    for number in numbers:
        assert number[-1] == 1 or (*number[:-1], number[-1] - 1) in numbers, number
        assert len(number) == 2 or number[:-1] in numbers, number


def test_no_file_claims_compliance():
    files = [*RULES.glob(f"{NAME}*.yaml"), RULES / "ncs2_sections.txt", ROOT / "docs" / "ncs2-coverage.md"]
    assert len(files) == 5
    for path in files:
        assert "complian" not in path.read_text(encoding="utf-8").lower(), path.name


def test_every_check_is_on_or_not_part_of_the_standard(engine):
    """No check is "off": every rule of NCS-2 a check can see is assessed, and the rest are not
    part of the standard (named on the coverage page). The standard sets no date and does not
    cover email."""
    assert engine.milestones == []
    assert engine.checks_off() == []
    assert sorted(engine.checks_not_in_standard()) == [
        "certificate.milestones", "domain.dkim", "domain.dmarc", "domain.mta_sts", "domain.spf",
        "ipsec.encryption_family", "tls.cipher_family",
    ]
    for check in ("tls.cipher_suites", "tls.encrypt_then_mac", "certificate.validity"):
        assert engine.rules["checks"][check] == "on"


def test_the_self_test_contacts_no_new_host():
    cases = load_cases(NAME)
    assert cases
    assert {(case["host"].lower(), case["port"]) for case in cases} <= allowed_endpoints()


# --- TLS key exchange -----------------------------------------------------------------------


@pytest.mark.parametrize("group, state, band", [
    ("SecP384r1MLKEM1024", "hybrid_accepted", 5),
    ("X25519MLKEM768", "pq_not_paired", 4),
    ("SecP256r1MLKEM768", "pq_not_paired", 4),
    ("MLKEM768", "pq_not_paired", 4),
    ("MLKEM1024", "pq_not_paired", 4),
    ("secp384r1", "classical_only", 2),
    ("secp521r1", "classical_only", 2),
    ("x448", "classical_only", 2),
    ("ffdhe3072", "classical_only", 2),
    ("MLKEM512", "classical_only", 1),       # 2-5-4 footnote 10: constrained systems only
    ("x25519", "classical_only", 1),
    ("secp256r1", "classical_only", 1),
    ("ffdhe2048", "classical_only", 1),
])
def test_readiness_and_band_of_a_tls_group(engine, group, state, band):
    finding = _tls(engine, group)
    assert (finding.pq_readiness, finding.readiness_band) == (state, band)
    assert ("key_exchange_not_approved" in _keys(finding)) == (band == 1)


TLS_KEY_EXCHANGE_FINDINGS = [
    ("X25519MLKEM768", "basic", "key_exchange_not_paired"),
    ("SecP256r1MLKEM768", "basic", "key_exchange_not_paired"),
    ("MLKEM768", "basic", "key_exchange_not_paired"),
    ("MLKEM1024", "basic", "key_exchange_not_paired"),
    ("MLKEM1024", "advanced", "key_exchange_not_paired"),
    ("X25519MLKEM768", "advanced", "key_exchange_below_level"),   # 2-5-4-2, Nayef 2026-12-15
    ("SecP256r1MLKEM768", "advanced", "key_exchange_below_level"),
    ("MLKEM768", "advanced", "key_exchange_below_level"),
]


@pytest.mark.parametrize("group, level, finding_key", TLS_KEY_EXCHANGE_FINDINGS)
def test_post_quantum_that_falls_short_stays_in_band_4(engine, group, level, finding_key):
    """2-5-2 and 2-5-4-2: it falls short, and it still protects against a quantum computer."""
    finding = _tls(engine, group, level)
    assert finding.readiness_band == 4
    assert "key_exchange_not_approved" not in _keys(finding)


@pytest.mark.parametrize("group, level, finding_key", TLS_KEY_EXCHANGE_FINDINGS)
def test_post_quantum_that_falls_short_is_a_finding(engine, group, level, finding_key):
    assert finding_key in _keys(_tls(engine, group, level))


@pytest.mark.parametrize("group, state, band", [
    ("SecP384r1MLKEM1024", "hybrid_accepted", 5),
    ("secp384r1", "classical_only", 2),       # 2-4-3-1 footnote 8: TLS keeps P-384
    ("p-521", "classical_only", 2),
    ("ffdhe3072", "classical_only", 1),       # no FFDH at advanced, 2-4-2-2
])
def test_tls_groups_at_the_advanced_level(engine, group, state, band):
    finding = _tls(engine, group, "advanced")
    assert (finding.pq_readiness, finding.readiness_band) == (state, band)


def _probed(monkeypatch, engine, protocol: str, observation, level: str | None = None):
    """One SSH or IKE endpoint, from a canned observation through the probe, the scorer and
    the band. The same as the helper in test_profile.py."""
    import asyncio

    from pqc_scan import probes

    async def fake(*args, **kwargs):
        return observation

    monkeypatch.setattr(probes, "probe_ssh" if protocol == "ssh" else "probe_ike", fake)
    target = Target(hostname="x.example", port=22 if protocol == "ssh" else 500, protocol=protocol, classification=level)
    finding = asyncio.run(probes.probe_for(protocol)(target, probes.ProbeContext(engine=engine)))
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def _ike_choosing(group: str):
    from pqc_scan.ike_probe import IKEObservation

    return IKEObservation(
        responded=True, version_major=2, encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
        prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group=group,
    )


def _ssh_offering(*methods: str):
    from pqc_scan.ssh_probe import SSHObservation

    return SSHObservation(
        banner="SSH-2.0-test", protocol_version="2.0", software="test", kex_algorithms=list(methods),
        host_key_algorithms=["ecdsa-sha2-nistp521"], ciphers=["aes256-gcm@openssh.com"], macs=[],
    )


@pytest.mark.parametrize("group, level, state, band, finding_key", [
    ("ML_KEM_768", "basic", "pq_not_paired", 4, "key_exchange_not_paired"),
    ("ML_KEM_1024", "basic", "pq_not_paired", 4, "key_exchange_not_paired"),
    ("ML_KEM_768", "advanced", "pq_below_level", 4, "key_exchange_below_level"),
    ("ML_KEM_1024", "advanced", "pq_not_paired", 4, "key_exchange_not_paired"),
    ("ECP_384", "advanced", "classical_only", 1, None),
])
def test_ike_groups_by_level(engine, monkeypatch, group, level, state, band, finding_key):
    """2-5-2 and 2-5-4-2 in IKE."""
    finding = _probed(monkeypatch, engine, "ipsec", _ike_choosing(group), level)
    assert (finding.pq_readiness, finding.readiness_band) == (state, band)


@pytest.mark.parametrize("group, level, finding_key", [
    ("ML_KEM_768", "basic", "key_exchange_not_paired"),
    ("ML_KEM_768", "advanced", "key_exchange_below_level"),
])
def test_an_ike_group_that_falls_short_is_a_finding(engine, monkeypatch, group, level, finding_key):
    assert finding_key in _keys(_probed(monkeypatch, engine, "ipsec", _ike_choosing(group), level))


@pytest.mark.parametrize("methods, level, state, band, finding_key", [
    (["mlkem768x25519-sha256", "ecdh-sha2-nistp384"], "basic", "pq_open_reading", 4, None),
    (["mlkem768x25519-sha256", "ecdh-sha2-nistp521"], "advanced", "pq_below_level", 4, "key_exchange_below_level"),
    (["mlkem1024nistp384-sha384", "ecdh-sha2-nistp521"], "advanced", "hybrid_accepted", 5, None),
])
def test_ssh_key_exchange_by_level(engine, monkeypatch, methods, level, state, band, finding_key):
    """4-5-3-1 and 4-5-3-2. The basic SSH methods are an open reading (open point 1), not a
    finding; at advanced, ML-KEM-768 is below the level."""
    finding = _probed(monkeypatch, engine, "ssh", _ssh_offering(*methods), level)
    assert (finding.pq_readiness, finding.readiness_band) == (state, band)


def test_ml_kem_768_in_ssh_at_advanced_is_a_finding(engine, monkeypatch):
    finding = _probed(monkeypatch, engine, "ssh", _ssh_offering("mlkem768x25519-sha256", "ecdh-sha2-nistp521"), "advanced")
    assert "key_exchange_below_level" in _keys(finding)


def test_a_host_is_never_told_that_p_384_is_better_than_its_post_quantum_group(engine):
    finding = _tls(engine, "X25519MLKEM768", groups_supported=["X25519MLKEM768", "secp384r1"])
    assert "capability_exceeds_default_negotiation" not in _keys(finding)


def test_a_certificate_problem_does_not_make_post_quantum_dated(engine):
    """Most public sites: X25519MLKEM768 with a P-256 certificate."""
    finding = _tls(engine, "X25519MLKEM768", certificate={
        "pub_key_algo": "ECDSA", "pub_key_size": 256, "pub_key_curve": "secp256r1",
        "sig_algo": "ecdsa-with-SHA384", "sig_hash": "sha384",
    })
    assert _keys(finding) == {"classification_curve_violation", "key_exchange_not_paired", "ca_signature_not_post_quantum"}
    assert finding.readiness_band == 4


@pytest.mark.parametrize("suite", ["ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-SHA256", "ECDHE-RSA-CHACHA20-POLY1305"])
def test_tls_1_2_is_accepted_for_legacy_systems(engine, suite):
    """4-3-1: the version alone does not lower the band."""
    finding = _tls(engine, "secp384r1", tls_version="TLSv1.2", cipher_suite=suite)
    assert _keys(finding) == set()
    assert finding.readiness_band == 2


def test_tls_1_1_is_not_accepted(engine):
    finding = _tls(engine, "secp384r1", tls_version="TLSv1.1", cipher_suite="ECDHE-RSA-AES256-SHA")
    assert "tls_version_not_approved" in _keys(finding)
    assert finding.readiness_band == 1


@pytest.mark.parametrize("bits, too_small", [(2048, True), (3071, True), (3072, False), (4096, False)])
def test_a_measured_dh_prime_needs_3072_bits(engine, bits, too_small):
    """2-4-2-3. No DHE suite is in 4-3-3 or 4-3-4, so the suite is a finding at any size."""
    finding = _tls(engine, f"dhe-{bits}", tls_version="TLSv1.2", cipher_suite="DHE-RSA-AES256-GCM-SHA384")
    assert ("key_exchange_not_approved" in _keys(finding)) == too_small
    assert "cipher_suite_not_accepted" in _keys(finding)
    assert finding.readiness_band == 1


def test_static_rsa_key_transport_is_dated(engine):
    used = _tls(engine, "rsa_kx", tls_version="TLSv1.2", cipher_suite="AES256-GCM-SHA384")
    assert {"no_forward_secrecy", "key_exchange_not_approved"} <= _keys(used)
    accepted = _tls(engine, "secp384r1", **TLS12, accepted_cipher_suites=["TLS_RSA_WITH_AES_128_GCM_SHA256"])
    assert "static_rsa_key_transport_accepted" in _keys(accepted)
    assert _keys(accepted) <= {"static_rsa_key_transport_accepted", "unapproved_cipher_accepted"}
    assert used.readiness_band == accepted.readiness_band == 1


@pytest.mark.parametrize("better", ["secp384r1", "X25519MLKEM768", "SecP384r1MLKEM1024"])
def test_x25519_stays_dated_and_the_advice_names_the_setting(engine, better):
    finding = _tls(engine, "x25519", accepts=better)
    assert finding.readiness_band == 1
    advice = next(a for a in actions_for(finding, engine) if a.trigger == "capability_exceeds_default_negotiation")
    assert advice.effort == "config"
    assert "already accepts a better group" in advice.action


def test_an_accepted_classical_group_with_post_quantum_support_is_pq_capable(engine):
    assert _tls(engine, "secp384r1", accepts="X25519MLKEM768").readiness_band == 3


def test_the_advice_is_to_add_secp384r1mlkem1024_alongside(engine):
    advice = actions_for(_tls(engine, "X25519MLKEM768"), engine)
    assert [item.effort for item in advice] == ["vendor"]
    assert "Add SecP384r1MLKEM1024 alongside" in advice[0].action
    assert "add ML-KEM as an additional key exchange" in advice[0].action      # IKEv2


def test_no_advice_names_a_hybrid_the_standard_does_not_accept(engine):
    """2-5-2 rules both out, so nobody is told to offer one, or to keep it."""
    remediation = engine.rules["remediation"]
    entries = [entry for block in ("readiness", "findings") for entry in remediation[block].values()]
    assert len(entries) > 25
    for entry in entries:
        assert "X25519MLKEM768" not in entry["action"]
        assert "SecP256r1MLKEM768" not in entry["action"]


def test_band_5_does_not_say_ready(engine):
    """The key exchange is done; almost every CA signature still falls short of 5-1-7."""
    top = engine.scoring["readiness_band"]["levels"][5]
    words = " ".join(str(top[key]) for key in ("name", "verdict", "verdict_meaning", "legend", "summary"))
    assert "ready" not in words.lower()
    assert "certificate can still fall short" in top["verdict_meaning"]
    # The short terminal view shows the first sentence of the advice and not the meaning of band 5.
    advice = actions_for(_tls(engine, "SecP384r1MLKEM1024"), engine)[0]
    assert "certificates are the remaining work" in advice.action.split(". ")[0]


# --- Findings by class (R20) ----------------------------------------------------------------


@pytest.mark.parametrize("key, section", BY_CLASS.items())
def test_every_finding_by_class_has_its_section_and_its_advice(engine, key, section):
    rules = engine.rules
    assert section in rules["controls"][key].split(", ")
    assert key in rules["text"]["short_findings"]
    advice = rules["remediation"]["findings"][key]
    assert advice["effort"] == ("config" if key in ("ssh_separate_mac_offered", "key_exchange_below_level") else "vendor")


@pytest.mark.parametrize("key, state", [("key_exchange_not_paired", "pq_not_paired"), ("key_exchange_below_level", "pq_below_level")])
def test_a_key_exchange_finding_carries_the_advice_of_its_state(engine, key, state):
    """Advice with the same text as the readiness state is shown once (R20)."""
    remediation = engine.rules["remediation"]
    assert remediation["findings"][key]["action"] == remediation["readiness"][state]["action"]


@pytest.mark.parametrize("sig_algo, sig_hash, expected", [
    ("ecdsa-with-SHA384", "sha384", {"ca_signature_not_post_quantum"}),
    ("RSASSA-PSS", "sha384", {"ca_signature_not_post_quantum"}),
    ("sha384WithRSAEncryption", "sha384", {"ca_signature_not_post_quantum", "ca_signature_not_pss"}),
    ("ML-DSA-87", None, {"ca_signature_not_paired"}),
])
def test_a_ca_signature_that_falls_short_is_a_finding(engine, sig_algo, sig_hash, expected):
    finding = _tls(engine, "SecP384r1MLKEM1024", certificate={
        "pub_key_algo": "RSA", "pub_key_size": 3072, "sig_algo": sig_algo, "sig_hash": sig_hash,
    })
    assert _keys(finding) == expected
    assert finding.readiness_band == 5


def test_tls12_rsa_pkcs1_handshake_signature_uses_the_validation_penalty(engine):
    certificate = {
        "pub_key_algo": "RSA", "pub_key_size": 4096,
        "sig_algo": "RSASSA-PSS", "sig_hash": "sha384",
    }
    clean = _judge(
        engine, certificate=certificate, tls_version="TLSv1.2",
        cipher_suite="ECDHE-RSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
        pq_status="not_supported",
    )
    rejected = _judge(
        engine, certificate=certificate, tls_version="TLSv1.2",
        cipher_suite="ECDHE-RSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
        pq_status="not_supported", validation_failures=["tls_signature_not_accepted"],
    )
    assert rejected.authentication_score == clean.authentication_score + 20
    assert "tls_signature_not_accepted (NCS2-2-4-1-7, NCS2-3-8)" in rejected.rule_findings
    assert "tls_signature_not_accepted" not in clean.validation_failures
    assert "tls.signature_schemes" not in engine.rules.get("class_findings", {})
    assert engine.classify_tls_signature_scheme("rsa_pss_rsae_sha256") == "ACCEPTED"
    assert engine.classify_tls_signature_scheme("rsa_pkcs1_sha256") == "NOT_ACCEPTED"
    advice = [
        item for item in actions_for(rejected, engine)
        if item.trigger.startswith("tls_signature_not_accepted")
    ]
    assert len(advice) == 1 and "RSA-PSS" in advice[0].action


def test_a_separate_ssh_mac_is_a_finding(engine):
    finding = _ssh(
        engine, "basic", ["ecdh-sha2-nistp384"], ["ecdsa-sha2-nistp384"], ["aes128-gcm@openssh.com"], ["hmac-sha2-256"],
    )
    assert _keys(finding) == {"ssh_separate_mac_offered"}
    assert finding.readiness_band == 2


# --- Levels ---------------------------------------------------------------------------------


@pytest.mark.parametrize("suite, advanced", [
    ("TLS_AES_128_GCM_SHA256", {"symmetric_not_accepted", "cipher_suite_not_accepted"}),
    ("TLS_AES_256_GCM_SHA384", set()),
    ("TLS_CHACHA20_POLY1305_SHA256", set()),
])
def test_aes_128_is_for_the_basic_level(engine, suite, advanced):
    """4-3-5 and 4-3-6."""
    assert _keys(_tls(engine, "SecP384r1MLKEM1024", cipher_suite=suite)) == set()
    assert _keys(_tls(engine, "SecP384r1MLKEM1024", "advanced", cipher_suite=suite)) == advanced


@pytest.mark.parametrize("suite, basic, advanced", [
    ("ECDHE-RSA-AES128-GCM-SHA256", True, False),
    ("ECDHE-RSA-AES256-GCM-SHA384", True, True),
    ("ECDHE-ECDSA-CHACHA20-POLY1305", True, True),
    ("ECDHE-RSA-AES128-SHA256", True, False),
    ("ECDHE-RSA-AES128-SHA", False, False),          # SHA-1 MAC
    ("ECDHE-ECDSA-AES128-CCM8", False, False),       # 64-bit tag
    ("DHE-RSA-AES256-GCM-SHA384", False, False),     # no DHE suite in 4-3-3 or 4-3-4
])
def test_tls_1_2_suites_by_name_and_level(engine, suite, basic, advanced):
    """R3: the exact suites of 4-3-3 (basic) and 4-3-4 (advanced)."""
    for level, accepted in (("basic", basic), ("advanced", advanced)):
        finding = _tls(engine, "secp384r1", level, tls_version="TLSv1.2", cipher_suite=suite)
        assert ("cipher_suite_not_accepted" in _keys(finding)) == (not accepted), level


def _chain(engine: RuleEngine, level: str, *certificates: dict) -> HostFinding:
    """A TLS endpoint with SecP384r1MLKEM1024 and the chain given, leaf first."""
    known, prints = {}, []
    for i, cert in enumerate(certificates):
        fingerprint = f"{i:064x}"
        fields = {"subject_cn": f"c{i}", "issuer": f"CN=c{i + 1}", "pub_key_algo": "RSA", "pub_key_size": 4096,
                  "sig_algo": "sha384WithRSAEncryption", "sig_hash": "sha384", **cert}
        known[fingerprint] = CertificateData(
            fingerprint_sha256=fingerprint, usages=[], sig_classification=engine.classify_signature(fields["sig_algo"]), **fields,
        )
        prints.append(fingerprint)
    finding = HostFinding(target=Target(hostname="x.example", port=443, classification=level), service="tls",
                          negotiated_group="SecP384r1MLKEM1024", pq_status="supported", **TLS13)
    finding.certificate_fingerprints = prints
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, known, engine)
    scorer.list_validation_failures(finding)
    scorer.assign_readiness_band(finding)
    return finding


@pytest.mark.parametrize("sig_algo, sig_hash, basic, advanced", [
    ("sha256WithRSAEncryption", "sha256", "NOT_PSS", "NOT_ACCEPTED"),
    ("sha384WithRSAEncryption", "sha384", "NOT_PSS", "NOT_PSS"),
    ("RSASSA-PSS", "sha384", "NOT_QUANTUM_SAFE", "NOT_QUANTUM_SAFE"),
    ("ecdsa-with-SHA256", "sha256", "NOT_QUANTUM_SAFE", "NOT_ACCEPTED"),
    ("ecdsa-with-SHA384", "sha384", "NOT_QUANTUM_SAFE", "NOT_QUANTUM_SAFE"),
    ("ecdsa-with-SHA3-256", "sha3-256", "NOT_QUANTUM_SAFE", "NOT_ACCEPTED"),
    ("sha1WithRSAEncryption", "sha1", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("ecdsa-with-SHA1", "sha1", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("ecdsa-with-SHA224", "sha224", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("md5WithRSAEncryption", "md5", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("ed25519", None, "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("ed448", None, "NOT_QUANTUM_SAFE", "NOT_QUANTUM_SAFE"),
    ("dsa-with-sha256", "sha256", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("ML-DSA-44", None, "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("ML-DSA-65", None, "NOT_PAIRED", "NOT_ACCEPTED"),
    ("ML-DSA-87", None, "NOT_PAIRED", "NOT_PAIRED"),
    ("SLH-DSA-SHA2-128s", None, "NOT_PAIRED", "NOT_ACCEPTED"),
    ("SLH-DSA-SHAKE-256f", None, "NOT_PAIRED", "NOT_PAIRED"),
])
def test_certificate_signatures_by_level(engine, sig_algo, sig_hash, basic, advanced):
    """2-3, 2-4, 2-5 and 5-1-9. Only NOT_ACCEPTED raises `signature_not_approved`. The rest falls
    short of 5-1-7, 2-4-1-7 or 2-5-2, which are findings of their own (R20)."""
    for level, expected in (("basic", basic), ("advanced", advanced)):
        assert engine.at(level).classify_signature(sig_algo) == expected, level
        hashes = engine.at(level).rules["hashes"]
        if sig_hash:
            assert any(sig_hash in names for names in hashes.values())
        finding = _tls(engine, "SecP384r1MLKEM1024", level, certificate={
            "pub_key_algo": "RSA", "pub_key_size": 3072, "sig_algo": sig_algo, "sig_hash": sig_hash,
        })
        assert ("signature_not_approved" in _keys(finding)) == (expected == "NOT_ACCEPTED"), level


@pytest.mark.parametrize("name, advanced", [
    ("id-MLDSA87-ECDSA-P384-SHA512", "REVIEW"),
    ("id-MLDSA87-Ed448-SHAKE256", "REVIEW"),
    ("id-MLDSA65-RSA4096-PSS-SHA512", "NOT_ACCEPTED"),      # ML-DSA-65 is basic only, 2-5-6-1
])
def test_a_hybrid_signature_is_not_taken_for_ml_dsa_alone(engine, name, advanced):
    """RFC 10073 names. The engine does not give them yet (R13), and no pattern may guess."""
    assert engine.classify_signature(name) == "REVIEW"
    assert engine.at("advanced").classify_signature(name) == advanced


# --- Certificate keys -----------------------------------------------------------------------


@pytest.mark.parametrize("algorithm, bits, curve, expected", [
    ("RSA", 2048, None, {"key_size_below_minimum"}),
    ("RSA", 3072, None, set()),
    ("ECDSA", 256, "secp256r1", {"classification_curve_violation"}),
    ("ECDSA", 384, "secp384r1", set()),
    ("ECDSA", 521, "p-521", set()),
    ("ECDSA", 384, "brainpoolP384r1", set()),
    ("ECDSA", 512, "brainpoolP512r1", set()),
    ("ECDSA", 256, "brainpoolP256r1", {"classification_curve_violation"}),
    ("Ed448", 448, "ed448", set()),
    ("Ed25519", 256, "ed25519", {"classification_curve_violation", "certificate_key_not_accepted"}),
])
def test_the_key_of_the_server_certificate(engine, algorithm, bits, curve, expected):
    """5-1-4-1 and 5-1-5-1, the same at both levels."""
    for level in ("basic", "advanced"):
        finding = _tls(engine, "SecP384r1MLKEM1024", level, certificate={
            "pub_key_algo": algorithm, "pub_key_size": bits, "pub_key_curve": curve,
            "sig_algo": "ecdsa-with-SHA384", "sig_hash": "sha384",
        })
        assert _keys_besides_the_ca_signature(finding) == expected


def test_a_leaf_alone_leaves_the_other_roles_not_observed(engine):
    finding = _tls(engine, "SecP384r1MLKEM1024", certificate={
        "pub_key_algo": "ECDSA", "pub_key_size": 384, "pub_key_curve": "secp384r1",
        "sig_algo": "ecdsa-with-SHA384", "sig_hash": "sha384",
    })
    notes = [item for item in finding.rule_findings if "(not observed" in item]
    assert any(item.startswith("certificate_root") for item in notes)
    assert finding.readiness_band == 5


@pytest.mark.parametrize("days, level, too_long", [
    (731, "basic", False), (732, "basic", True), (366, "advanced", False), (398, "advanced", True),
])
def test_the_lifetime_of_a_server_certificate(engine, days, level, too_long):
    """5-2-3 and 5-2-4: 2 years at basic, 1 at advanced, counted as calendar years."""
    from datetime import UTC, datetime, timedelta

    start = datetime(2026, 1, 1, tzinfo=UTC)
    finding = _chain(engine, level, {"not_before": start, "not_after": start + timedelta(days=days)})
    assert ("certificate_validity_too_long" in _keys(finding)) == too_long


def test_a_lifetime_that_is_too_long_is_a_finding_and_moves_no_band(engine):
    """Nayef, 2026-12-15: as certificate validity under the ISM, it does not block band 2."""
    from datetime import UTC, datetime, timedelta

    start = datetime(2026, 1, 1, tzinfo=UTC)
    within = _chain(engine, "basic", {"not_before": start, "not_after": start + timedelta(days=731)})
    too_long = _chain(engine, "basic", {"not_before": start, "not_after": start + timedelta(days=800)})
    assert "certificate_validity_too_long" in _keys(too_long)
    assert too_long.readiness_band == within.readiness_band
    scoring = yaml.safe_load((RULES / f"{NAME}.scoring.yaml").read_text(encoding="utf-8"))

    def blocked(node):
        if isinstance(node, dict):
            for key, value in node.items():
                yield from value if key == "blocked_by_findings" else blocked(value)
        elif isinstance(node, list):
            for item in node:
                yield from blocked(item)

    assert "cipher_suite_not_accepted" in set(blocked(scoring))   # the walk finds the lists
    assert "certificate_validity_too_long" not in set(blocked(scoring))


@pytest.mark.parametrize("algorithm, expected", [
    ("RSA", "NOT_QUANTUM_SAFE"), ("ECDSA", "NOT_QUANTUM_SAFE"), ("Ed448", "NOT_QUANTUM_SAFE"),
    ("ML-DSA-87", "NOT_PAIRED"), ("ML-DSA-65", "NOT_PAIRED"), ("SLH-DSA", "NOT_PAIRED"),
    ("ML-DSA-44", "NOT_ACCEPTED"), ("DH", "NOT_ACCEPTED"), ("DSA", "NOT_ACCEPTED"), ("Ed25519", "NOT_ACCEPTED"),
])
def test_the_type_of_a_certificate_key(engine, algorithm, expected):
    """5-1-1 to 5-1-6 name RSA, curves and PQC, and 2-5-2 asks for PQC in a hybrid."""
    assert engine.rules["public_key_algorithms"][algorithm] == expected


@pytest.mark.parametrize("algorithm, bits, basic, advanced", [
    ("ML-DSA-87", 0, {"certificate_key_not_paired"}, {"certificate_key_not_paired"}),
    ("ML-DSA-65", 0, {"certificate_key_not_paired"}, {"certificate_key_not_accepted"}),   # open point 8
    ("ML-DSA-44", 0, {"certificate_key_not_accepted"}, {"certificate_key_not_accepted"}),  # open point 5
    ("DSA", 3072, {"certificate_key_not_accepted"}, {"certificate_key_not_accepted"}),
    ("RSA", 3072, set(), set()),                                                         # 4-3-4 footnote 25
])
def test_the_leaf_key_is_judged_by_type_and_level(engine, algorithm, bits, basic, advanced):
    """R6: certificate.key_type, with ML-DSA alone NOT_PAIRED through class_findings."""
    for level, expected in (("basic", basic), ("advanced", advanced)):
        finding = _tls(engine, "SecP384r1MLKEM1024", level, certificate={
            "pub_key_algo": algorithm, "pub_key_size": bits, "sig_algo": "ecdsa-with-SHA384", "sig_hash": "sha384",
        })
        assert _keys_besides_the_ca_signature(finding) == expected, level


@pytest.mark.parametrize("exponent, too_small", [(3, True), (65537, False)])
def test_the_rsa_exponent(engine, exponent, too_small):
    """2-4-1-6: an odd exponent larger than 2^16. 65537 passes and 3 does not, at both levels
    (Nayef, 2026-12-15)."""
    for level in ("basic", "advanced"):
        finding = _chain(engine, level, {"pub_key_size": 3072, "pub_key_exponent": exponent})
        assert ("key_exponent_below_minimum" in _keys(finding)) == too_small, level


@pytest.mark.parametrize("root_key, level, finding_key", [
    ("ML-DSA-65", "basic", "root_key_type_not_accepted"),
    ("ML-DSA-87", "basic", None),
])
def test_a_root_takes_post_quantum_at_the_advanced_level_only(engine, root_key, level, finding_key):
    """5-1-3-1: a root uses advanced PQC, also for a basic target."""
    finding = _chain(
        engine, level, {}, {"pub_key_algo": root_key, "pub_key_size": 0, "is_self_signed": True,
                            "sig_algo": "ML-DSA-87", "sig_hash": None},
    )
    assert ("root_key_type_not_accepted" in _keys(finding)) == (finding_key is not None)


# --- SSH ------------------------------------------------------------------------------------


def _ssh(engine: RuleEngine, level: str, kex: list[str], keys: list[str], ciphers: list[str], macs: list[str]):
    rules = engine.at(level)

    def rows(category: str, names: list[str]) -> list[dict]:
        return [{"name": n, "classification": rules.classify_ssh(category, n), "in_use": False} for n in names]

    return _judge(engine, level, service="ssh", negotiated_group=kex[0], algorithms={
        "key_exchange": rows("key_exchange", kex), "signature": rows("host_keys", keys),
        "cipher": rows("ciphers", ciphers), "mac": rows("macs", macs),
    })


def test_an_ssh_server_on_the_basic_list_has_no_finding(engine):
    """Everything in 4-5-2-1, 4-5-3-1 and 4-5-4-1."""
    finding = _ssh(
        engine, "basic",
        ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem512-sha256", "mlkem768-sha256", "ecdh-sha2-nistp384"],
        ["ecdsa-sha2-nistp384"], ["aes128-gcm@openssh.com"], ["AEAD_AES_128_GCM"],
    )
    assert finding.rule_findings == []
    assert finding.readiness_band == 4


def test_an_ssh_server_on_the_advanced_list_has_no_finding(engine):
    """Everything in 4-5-2-2, 4-5-3-2 and 4-5-4-2."""
    finding = _ssh(
        engine, "advanced",
        ["mlkem1024nistp384-sha384", "mlkem1024-sha384", "ecdh-sha2-nistp521", "curve448-sha512"],
        ["ecdsa-sha2-nistp521", "ssh-ed448"],
        ["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"], ["AEAD_AES_256_GCM"],
    )
    assert finding.rule_findings == []
    assert finding.readiness_band == 5


def test_ssh_algorithms_off_the_list_are_named(engine):
    finding = _ssh(
        engine, "basic", ["curve25519-sha256"], ["ssh-ed25519"], ["aes256-ctr"], ["hmac-sha1"],
    )
    text = " ".join(finding.rule_findings)
    assert all(name in text for name in ("curve25519-sha256", "ssh-ed25519", "aes256-ctr", "hmac-sha1"))
    assert "(NCS2-4-5)" in text
    assert finding.readiness_band == 1


def test_basic_ssh_items_are_not_accepted_at_advanced(engine):
    advanced = engine.at("advanced")
    assert advanced.classify_ssh("host_keys", "ecdsa-sha2-nistp384") == "NOT_ACCEPTED"
    assert advanced.classify_ssh("ciphers", "aes128-gcm@openssh.com") == "NOT_ACCEPTED"


@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_a_separate_mac_is_off_the_list_and_does_not_move_the_band(engine, level):
    """4-5-4 lists only ciphers that protect integrity themselves."""
    rules = engine.at(level)
    for name in ("hmac-sha2-256", "hmac-sha2-512", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"):
        assert rules.classify_ssh("macs", name) == "SEPARATE_MAC"
    for name in ("hmac-sha1", "hmac-md5", "umac-128-etm@openssh.com"):
        assert rules.classify_ssh("macs", name) == "NOT_ACCEPTED"
    finding = _ssh(
        engine, level, ["mlkem1024nistp384-sha384"], ["ecdsa-sha2-nistp521"], ["aes256-gcm@openssh.com"], ["hmac-sha2-512"],
    )
    assert finding.readiness_band == 5


def test_the_aead_mac_names_follow_the_level(engine):
    """4-5-4-1 and 4-5-4-2."""
    advanced = engine.at("advanced")
    assert engine.classify_ssh("macs", "AEAD_AES_128_GCM") == "ACCEPTED"
    assert advanced.classify_ssh("macs", "AEAD_AES_128_GCM") == "NOT_ACCEPTED"
    assert advanced.classify_ssh("macs", "AEAD_AES_256_GCM") == "ACCEPTED"


@pytest.mark.parametrize("name, basic, advanced", [
    ("ecdsa-sha2-nistp384", "NOT_QUANTUM_SAFE", "NOT_ACCEPTED"),
    ("ecdsa-sha2-nistp521", "NOT_QUANTUM_SAFE", "NOT_QUANTUM_SAFE"),
    ("ecdsa-sha2-nistp256", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("ssh-ed25519", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("rsa-sha2-512", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("ssh-rsa", "NOT_ACCEPTED", "NOT_ACCEPTED"),
])
def test_an_ssh_certificate_name_takes_the_class_of_its_key(engine, name, basic, advanced):
    """The engine strips the -cert suffix, so the profile lists the base names only (4-5-2)."""
    for level, expected in (("basic", basic), ("advanced", advanced)):
        rules = engine.at(level)
        listed = {entry for names in rules.rules["ssh"]["host_keys"].values() for entry in names}
        assert name in listed
        for suffix in ("-cert-v01@openssh.com", "-cert-v00@openssh.com"):
            assert name + suffix not in listed
            assert rules.classify_ssh("host_keys", name + suffix) == expected


# --- IPsec ----------------------------------------------------------------------------------


@pytest.mark.parametrize("category, name, basic, advanced", [
    ("encryption", "ENCR_AES_GCM_16_256", "ACCEPTED", "ACCEPTED"),
    ("encryption", "ENCR_AES_GCM_16_128", "ACCEPTED", "NOT_ACCEPTED"),   # 2-2-2-1-1
    ("encryption", "ENCR_AES_GCM_16", "ACCEPTED", "REVIEW"),             # the length was not read
    ("encryption", "ENCR_AES_CTR_256", "ACCEPTED", "ACCEPTED"),
    ("encryption", "ENCR_AES_GCM_12_256", "OPEN_READING", "OPEN_READING"),
    ("encryption", "ENCR_CHACHA20_POLY1305", "ACCEPTED", "ACCEPTED"),
    ("encryption", "ENCR_AES_GCM_8", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("encryption", "ENCR_AES_CBC", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("integrity", "AUTH_HMAC_SHA2_256_128", "ACCEPTED", "NOT_ACCEPTED"),
    ("integrity", "AUTH_HMAC_SHA2_512_256", "ACCEPTED", "ACCEPTED"),
    ("integrity", "ENCR_NULL_AUTH_AES_GMAC_128", "ACCEPTED", "NOT_ACCEPTED"),
    ("integrity", "ENCR_NULL_AUTH_AES_GMAC_256", "ACCEPTED", "ACCEPTED"),
    ("integrity", "AUTH_HMAC_SHA1_96", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("integrity", "AUTH_AES_CMAC_96", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("prf", "PRF_HMAC_SHA2_256", "ACCEPTED", "NOT_ACCEPTED"),
    ("prf", "PRF_AES128_CMAC", "ACCEPTED", "NOT_ACCEPTED"),
    ("dh_groups", "ML_KEM_768", "NOT_PAIRED", "BELOW_LEVEL"),
    ("dh_groups", "ML_KEM_1024", "NOT_PAIRED", "NOT_PAIRED"),
    ("dh_groups", "brainpoolP384r1", "NOT_QUANTUM_SAFE", "NOT_ACCEPTED"),
    ("dh_groups", "brainpoolP512r1", "NOT_QUANTUM_SAFE", "NOT_QUANTUM_SAFE"),
    ("dh_groups", "ECP_384", "NOT_QUANTUM_SAFE", "NOT_ACCEPTED"),
    ("dh_groups", "ECP_256", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("dh_groups", "MODP_2048", "NOT_ACCEPTED", "NOT_ACCEPTED"),
])
def test_ipsec_transforms_by_level(engine, category, name, basic, advanced):
    """4-2-1 to 4-2-4, with sections 2-2 to 2-5 and 3-3-2 for the key length, the PRF and the
    group."""
    assert engine.at("basic").classify_ipsec(category, name) == basic
    assert engine.at("advanced").classify_ipsec(category, name) == advanced


def test_every_table_of_a_level_lists_what_the_base_table_lists():
    """A level replaces a whole table. A name left out would fall to REVIEW without a word."""
    rules = RuleEngine(NAME).rules
    base = dict(rule_files._tables({key: value for key, value in rules.items() if key != "levels"}))
    for where, table in rule_files._tables({"levels": rules["levels"]}):
        names = {str(n).lower() for bucket, entries in table.items() if bucket != schema.NO_ENCRYPTION for n in entries}
        original = base[where.removeprefix("levels.advanced.")]
        expected = {str(n).lower() for bucket, entries in original.items() if bucket != schema.NO_ENCRYPTION for n in entries}
        assert names == expected, where


@pytest.mark.parametrize("key", ["classical_only", "pq_not_paired", "key_exchange_not_approved"])
def test_key_exchange_advice_covers_both_levels(engine, key):
    """A level cannot change the advice, so each line names what fits at basic and at advanced:
    in IKE, P-384 at basic and P-521 at advanced (NCS2-2-4-3-2)."""
    remediation = engine.rules["remediation"]
    entry = remediation["readiness"].get(key) or remediation["findings"][key]
    assert "at basic" in entry["action"] and "at advanced" in entry["action"]
    assert "P-521" in entry["action"]


# --- ECH (HPKE) ------------------------------------------------------------------------------

# The TLS group each HPKE KEM uses, or the hybrid TLS group with the same two halves. A KEM with
# no TLS group (the compact curves, secp256k1) is in NO_TLS_GROUP and is never accepted.
HPKE_KEM_TLS_GROUP = {
    "DHKEM(P-256, HKDF-SHA256)": "secp256r1",
    "DHKEM(P-384, HKDF-SHA384)": "secp384r1",
    "DHKEM(P-521, HKDF-SHA512)": "p-521",
    "DHKEM(X25519, HKDF-SHA256)": "x25519",
    "DHKEM(X25519+Elligator, HKDF-SHA256)": "x25519",
    "DHKEM(X448, HKDF-SHA512)": "x448",
    "X25519Kyber768Draft00": "X25519Kyber768Draft00",
    "ML-KEM-512": "MLKEM512",
    "ML-KEM-768": "MLKEM768",
    "ML-KEM-1024": "MLKEM1024",
    "MLKEM768-P256": "SecP256r1MLKEM768",
    "MLKEM1024-P384": "SecP384r1MLKEM1024",
    "X-Wing": "X25519MLKEM768",
}
NO_TLS_GROUP = {"DHKEM(CP-256, HKDF-SHA256)", "DHKEM(CP-384, HKDF-SHA384)", "DHKEM(CP-521, HKDF-SHA512)",
                "DHKEM(secp256k1, HKDF-SHA256)"}


def test_every_hpke_kem_is_placed_against_tls():
    # A KEM the registry adds must be placed here before the tie below can say anything of it.
    assert set(rule_files.common()["hpke_names"]["kems"].values()) == set(HPKE_KEM_TLS_GROUP) | NO_TLS_GROUP


# What NCS2-2-4-3-1 footnote 8 and NCS2-2-3-1-2 footnote 4 keep at advanced, "where an advanced
# one cannot be applied". Reading three makes that test inside HPKE, from the registry.
KEPT_BY_A_FOOTNOTE = {"DHKEM(P-384, HKDF-SHA384)", "MLKEM1024-P384", "HKDF-SHA384"}
ADVANCED_CURVES = ("P-521", "X448")


def _hpke_has_an_advanced_one(name):
    """Reading three: does HPKE have an advanced one in place of `name`, which a footnote keeps
    at advanced? Then the footnote does not apply in HPKE. Read off common.yaml hpke_names."""
    registry = rule_files.common()["hpke_names"]
    kems = list(registry["kems"].values())
    if name == "HKDF-SHA384":                                   # footnote 4
        return "HKDF-SHA512" in registry["kdfs"].values()
    if name == "DHKEM(P-384, HKDF-SHA384)":                     # footnote 8, a classical KEM
        return any(kem.startswith("DHKEM(") and any(curve in kem for curve in ADVANCED_CURVES) for kem in kems)
    if name == "MLKEM1024-P384":                                # footnote 8, the half of a hybrid
        return any("MLKEM1024" in kem.replace("-", "") and any(curve in kem for curve in ADVANCED_CURVES)
                   for kem in kems)
    raise AssertionError(f"{name} is not kept by a footnote")


def _footnote_falls_out(level):
    return {name for name in KEPT_BY_A_FOOTNOTE if level == "advanced" and _hpke_has_an_advanced_one(name)}


def test_reading_three_drops_p384_and_sha384_and_keeps_the_hybrid():
    assert _footnote_falls_out("advanced") == {"DHKEM(P-384, HKDF-SHA384)", "HKDF-SHA384"}
    assert _footnote_falls_out("basic") == set()


@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_ech_accepts_exactly_the_kems_whose_tls_group_is_accepted(engine, level):
    """At each level HPKE accepts what TLS accepts, no more (Nayef, 2026-12-17), less what a
    footnote keeps only where HPKE has an advanced one (reading three). TLS accepts a group it
    classes ACCEPTED or NOT_QUANTUM_SAFE; every other class raises a finding."""
    rules = engine.at(level).rules
    groups = rules["key_exchange_groups"]
    assert not groups.get("OPEN_READING"), "decide whether HPKE follows an open reading before adding one"
    accepted = {str(name).lower() for cls in ("ACCEPTED", "NOT_QUANTUM_SAFE") for name in groups.get(cls) or []}
    expected = {kem for kem, group in HPKE_KEM_TLS_GROUP.items() if group.lower() in accepted}
    assert set(rules["domain"]["ech"]["accepted_kems"]) == expected - _footnote_falls_out(level)


# The hash an HPKE KDF uses, as the profile's `hashes` table names it, and the cipher of an HPKE
# AEAD, as TLS cipher suite names spell it. SHAKE and TurboSHAKE are no HKDF: the verify: note on
# them keeps them out, not the hash table. Export-only is no cipher.
HPKE_KDF_HASH = {"HKDF-SHA256": "sha256", "HKDF-SHA384": "sha384", "HKDF-SHA512": "sha512"}
NOT_HKDF = {"SHAKE128", "SHAKE256", "TurboSHAKE128", "TurboSHAKE256"}
HPKE_AEAD_TLS_CIPHER = {"AES-128-GCM": "AES_128_GCM", "AES-256-GCM": "AES_256_GCM",
                        "ChaCha20Poly1305": "CHACHA20_POLY1305"}
NO_TLS_CIPHER = {"Export-only"}
TLS_SUITE = re.compile(r"^TLS_(?:ECDHE_(?:ECDSA|RSA)_WITH_)?(?P<cipher>AES_(?:128|256)_(?:GCM|CBC|CCM)|CHACHA20_POLY1305)"
                       r"(?:_(?P<hash>SHA256|SHA384))?$")


def _tls_suite_parts(name):
    """The cipher and hash of a TLS cipher suite. A CCM suite names no hash: its PRF is SHA-256
    (RFC 6655, RFC 7251)."""
    match = TLS_SUITE.match(name)
    assert match, f"{name}: place this suite before the HPKE tie can say anything of it"
    return match["cipher"], match["hash"] or "SHA256"


def test_every_hpke_kdf_and_aead_is_placed_against_tls():
    names = rule_files.common()["hpke_names"]
    assert set(names["kdfs"].values()) == set(HPKE_KDF_HASH) | NOT_HKDF
    assert set(names["aeads"].values()) == set(HPKE_AEAD_TLS_CIPHER) | NO_TLS_CIPHER


@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_ech_accepts_exactly_the_aeads_an_accepted_tls_suite_uses(engine, level):
    """The AEADs (NCS2-3-2-1, NCS2-3-2-3, AES-128 basic only by NCS2-2-2-1-1) are exactly the
    ciphers of the TLS suites accepted at each level, so the two tables stay in step (Nayef,
    2026-12-18)."""
    rules = engine.at(level).rules
    parts = [_tls_suite_parts(name) for suites in rules["tls"]["cipher_suites"].values() for name in suites]
    ciphers = {cipher for cipher, _ in parts}
    accepted = rules["domain"]["ech"]["accepted_aeads"]
    assert set(accepted) == {aead for aead, cipher in HPKE_AEAD_TLS_CIPHER.items() if cipher in ciphers}


@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_ech_accepts_exactly_the_hkdfs_whose_hash_the_level_accepts(engine, level):
    """At each level HPKE accepts HKDF with a hash the hash table accepts there, no more (Nayef,
    2026-12-18), less what footnote 4 keeps only where HPKE has HKDF-SHA512 (reading three)."""
    rules = engine.at(level).rules
    hashes = set(rules["hashes"]["ACCEPTED"])
    expected = {kdf for kdf, digest in HPKE_KDF_HASH.items() if digest in hashes}
    assert set(rules["domain"]["ech"]["accepted_kdfs"]) == expected - _footnote_falls_out(level)


def test_no_accepted_dhkem_uses_a_hash_its_level_refuses_as_a_kdf(engine):
    # The split the Review found: HKDF-SHA384 refused as a KDF but accepted inside DHKEM(P-384).
    for level in ("basic", "advanced"):
        ech = engine.at(level).rules["domain"]["ech"]
        inside = {kem.split(", ")[1].rstrip(")") for kem in ech["accepted_kems"] if kem.startswith("DHKEM(")}
        assert inside <= set(ech["accepted_kdfs"]), level


def test_classical_ech_is_a_note_at_both_levels(engine):
    # NCS2-2-5-1, as a TLS server on P-384 alone: classical only, no breach (Review, 2026-12-18).
    for level in ("basic", "advanced"):
        assert engine.at(level).rules["domain"]["ech"]["post_quantum_required"] is False
    assert engine.reference("hpke_kem_classical_only") == "NCS2-2-5-1"
