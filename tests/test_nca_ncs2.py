"""The NCA NCS-2:2026 profile: what it says about endpoints whose answer is known.

These are tests of the rule files, not of the engine. Each expectation names the section of the
standard behind it.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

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


def _keys(finding: HostFinding) -> set[str]:
    return {re.split(r"[\s:(]", item, maxsplit=1)[0] for item in finding.rule_findings}


# --- The files ------------------------------------------------------------------------------


def test_every_citation_is_a_section_of_the_standard():
    result = check_references(NAME)
    assert result.ok, result.detail


def test_the_seven_open_points_are_each_marked_once():
    result = check_rule_files(NAME)
    assert result.ok, result.detail
    text = (RULES / f"{NAME}.yaml").read_text(encoding="utf-8")
    assert sorted(re.findall(r"verify: open point (\d)", text)) == list("1234567")
    assert result.detail.startswith("7 entries")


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


def test_the_standard_sets_no_date_and_no_email_rule(engine):
    assert engine.milestones == []
    assert engine.checks_off() == [
        "tls.cipher_family", "certificate.milestones", "ipsec.encryption_family",
        "domain.spf", "domain.dmarc", "domain.dkim", "domain.mta_sts",
    ]


def test_the_self_test_contacts_no_new_host():
    cases = load_cases(NAME)
    assert cases
    assert {(case["host"].lower(), case["port"]) for case in cases} <= allowed_endpoints()


# --- TLS key exchange -----------------------------------------------------------------------


@pytest.mark.parametrize("group, state, band", [
    ("SecP384r1MLKEM1024", "hybrid_accepted", 5),
    ("X25519MLKEM768", "pq_open_reading", 4),
    ("SecP256r1MLKEM768", "pq_open_reading", 4),
    ("MLKEM768", "pq_open_reading", 4),
    ("MLKEM1024", "pq_open_reading", 4),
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


@pytest.mark.parametrize("group", ["X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768", "MLKEM1024"])
@pytest.mark.parametrize("level", ["basic", "advanced"])
def test_an_open_reading_is_never_a_breach(engine, group, level):
    finding = _tls(engine, group, level)
    assert finding.rule_findings == []
    assert finding.readiness_band == 4


def test_a_certificate_problem_does_not_make_post_quantum_dated(engine):
    """Most public sites: X25519MLKEM768 with a P-256 certificate."""
    finding = _tls(engine, "X25519MLKEM768", certificate={
        "pub_key_algo": "ECDSA", "pub_key_size": 256, "pub_key_curve": "secp256r1",
        "sig_algo": "ecdsa-with-SHA384", "sig_hash": "sha384",
    })
    assert _keys(finding) == {"classification_curve_violation"}
    assert finding.readiness_band == 4


@pytest.mark.parametrize("suite", ["ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-SHA256", "ECDHE-RSA-CHACHA20-POLY1305"])
def test_tls_1_2_is_accepted_for_legacy_systems(engine, suite):
    """4-3-1: the version alone does not lower the band."""
    finding = _tls(engine, "secp384r1", tls_version="TLSv1.2", cipher_suite=suite)
    assert finding.rule_findings == []
    assert finding.readiness_band == 2


def test_tls_1_1_is_not_accepted(engine):
    finding = _tls(engine, "secp384r1", tls_version="TLSv1.1", cipher_suite="ECDHE-RSA-AES256-SHA")
    assert "tls_version_not_approved" in _keys(finding)
    assert finding.readiness_band == 1


@pytest.mark.parametrize("bits, band", [(2048, 1), (3071, 1), (3072, 2), (4096, 2)])
def test_a_measured_dh_prime_needs_3072_bits(engine, bits, band):
    finding = _tls(engine, f"dhe-{bits}", tls_version="TLSv1.2", cipher_suite="DHE-RSA-AES256-GCM-SHA384")
    assert finding.readiness_band == band


def test_static_rsa_key_transport_is_dated(engine):
    used = _tls(engine, "rsa_kx", tls_version="TLSv1.2", cipher_suite="AES256-GCM-SHA384")
    assert {"no_forward_secrecy", "key_exchange_not_approved"} <= _keys(used)
    accepted = _tls(engine, "secp384r1", **TLS12, accepted_cipher_suites=["TLS_RSA_WITH_AES_128_GCM_SHA256"])
    assert _keys(accepted) == {"static_rsa_key_transport_accepted"}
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


def test_nobody_is_told_to_drop_the_hybrid_browsers_use(engine):
    advice = actions_for(_tls(engine, "X25519MLKEM768"), engine)
    assert [item.effort for item in advice] == ["vendor"]
    assert "Do not remove X25519MLKEM768" in advice[0].action


# --- Levels ---------------------------------------------------------------------------------


@pytest.mark.parametrize("suite, advanced", [
    ("TLS_AES_128_GCM_SHA256", ["symmetric_not_accepted (NCS2-4-3-4, NCS2-4-3-6)"]),
    ("TLS_AES_256_GCM_SHA384", []),
    ("TLS_CHACHA20_POLY1305_SHA256", []),
])
def test_aes_128_is_for_the_basic_level(engine, suite, advanced):
    """4-3-5 and 4-3-6."""
    assert _tls(engine, "SecP384r1MLKEM1024", cipher_suite=suite).rule_findings == []
    assert _tls(engine, "SecP384r1MLKEM1024", "advanced", cipher_suite=suite).rule_findings == advanced


@pytest.mark.parametrize("sig_algo, sig_hash, basic, advanced", [
    ("sha256WithRSAEncryption", "sha256", "NOT_QUANTUM_SAFE", "NOT_ACCEPTED"),
    ("sha384WithRSAEncryption", "sha384", "NOT_QUANTUM_SAFE", "NOT_QUANTUM_SAFE"),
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
    ("ML-DSA-65", None, "ACCEPTED", "NOT_ACCEPTED"),
    ("ML-DSA-87", None, "ACCEPTED", "ACCEPTED"),
    ("SLH-DSA-SHA2-128s", None, "ACCEPTED", "NOT_ACCEPTED"),
    ("SLH-DSA-SHAKE-256f", None, "ACCEPTED", "ACCEPTED"),
])
def test_certificate_signatures_by_level(engine, sig_algo, sig_hash, basic, advanced):
    """2-3, 2-4, 2-5 and 5-1-9. RSA and ECDSA are never a breach by themselves (5-1-7)."""
    for level, expected in (("basic", basic), ("advanced", advanced)):
        assert engine.at(level).classify_signature(sig_algo) == expected, level
        hashes = engine.at(level).rules["hashes"]
        if sig_hash:
            assert any(sig_hash in names for names in hashes.values())
        finding = _tls(engine, "SecP384r1MLKEM1024", level, certificate={
            "pub_key_algo": "RSA", "pub_key_size": 3072, "sig_algo": sig_algo, "sig_hash": sig_hash,
        })
        assert ("signature_not_approved" in _keys(finding)) == (expected == "NOT_ACCEPTED"), level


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
    ("Ed25519", 256, "ed25519", {"classification_curve_violation"}),
])
def test_the_key_of_the_server_certificate(engine, algorithm, bits, curve, expected):
    """5-1-4-1 and 5-1-5-1, the same at both levels."""
    for level in ("basic", "advanced"):
        finding = _tls(engine, "SecP384r1MLKEM1024", level, certificate={
            "pub_key_algo": algorithm, "pub_key_size": bits, "pub_key_curve": curve,
            "sig_algo": "ecdsa-with-SHA384", "sig_hash": "sha384",
        })
        assert _keys(finding) == expected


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
    """Everything in 4-5-2-1, 4-5-3-1 and 4-5-4-1, with the HMAC every server lists."""
    finding = _ssh(
        engine, "basic",
        ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem512-sha256", "mlkem768-sha256", "ecdh-sha2-nistp384"],
        ["ecdsa-sha2-nistp384"], ["aes128-gcm@openssh.com"], ["hmac-sha2-256"],
    )
    assert finding.rule_findings == []
    assert finding.readiness_band == 4


def test_an_ssh_server_on_the_advanced_list_has_no_finding(engine):
    """Everything in 4-5-2-2, 4-5-3-2 and 4-5-4-2."""
    finding = _ssh(
        engine, "advanced",
        ["mlkem1024nistp384-sha384", "mlkem1024-sha384", "ecdh-sha2-nistp521", "curve448-sha512"],
        ["ecdsa-sha2-nistp521", "ssh-ed448"],
        ["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"], ["hmac-sha2-512"],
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


# --- IPsec ----------------------------------------------------------------------------------


@pytest.mark.parametrize("category, name, basic, advanced", [
    ("encryption", "ENCR_AES_GCM_16", "ACCEPTED", "ACCEPTED"),
    ("encryption", "ENCR_AES_CTR", "ACCEPTED", "ACCEPTED"),
    ("encryption", "ENCR_AES_GCM_12", "OPEN_READING", "OPEN_READING"),
    ("encryption", "ENCR_AES_GCM_8", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("encryption", "ENCR_AES_CBC", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("integrity", "AUTH_HMAC_SHA2_256_128", "ACCEPTED", "NOT_ACCEPTED"),
    ("integrity", "AUTH_HMAC_SHA2_512_256", "ACCEPTED", "ACCEPTED"),
    ("integrity", "ENCR_NULL_AUTH_AES_GMAC_128", "ACCEPTED", "NOT_ACCEPTED"),
    ("integrity", "ENCR_NULL_AUTH_AES_GMAC_256", "ACCEPTED", "ACCEPTED"),
    ("integrity", "AUTH_HMAC_SHA1_96", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("prf", "PRF_HMAC_SHA2_256", "ACCEPTED", "NOT_ACCEPTED"),
    ("dh_groups", "ML_KEM_768", "OPEN_READING", "OPEN_READING"),
    ("dh_groups", "ECP_384", "NOT_QUANTUM_SAFE", "NOT_QUANTUM_SAFE"),
    ("dh_groups", "ECP_256", "NOT_ACCEPTED", "NOT_ACCEPTED"),
    ("dh_groups", "MODP_2048", "NOT_ACCEPTED", "NOT_ACCEPTED"),
])
def test_ipsec_transforms_by_level(engine, category, name, basic, advanced):
    """4-2-1 to 4-2-4, with sections 2-3 to 2-5 for the PRF and the group."""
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
