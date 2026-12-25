"""The ECH config reader (R18): what an HTTPS record says about HPKE."""
import asyncio
import base64
import contextlib
import os
import random
import struct

import pytest

from pqc_scan import dns_client, domain_probe, probes
from pqc_scan import profile as rule_files
from pqc_scan.dns_client import TYPES, Answer, Record
from pqc_scan.domain_probe import DomainObservation
from pqc_scan.ech import ECH_PARAM, ECH_VERSION, EchConfig, ech_configs, svc_params
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.remediation import actions_for
from pqc_scan.scoring import Scorer

# The `ech` parameter crypto.cloudflare.com published on 2026-12-16, read through 1.1.1.1.
CLOUDFLARE = base64.b64decode(
    "AEX+DQBBZgAgACDaT8wZFvGLuyJqvxbS1GDHFjhqyBMpA+0iYj0CBoVrDAAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA="
)


def _config(kem=0x0020, suites=((1, 1),), name=b"public.example", version=ECH_VERSION, config_id=7):
    key = os.urandom(32)
    body = (bytes([config_id]) + struct.pack(">H", kem) + struct.pack(">H", len(key)) + key
            + struct.pack(">H", 4 * len(suites)) + b"".join(struct.pack(">HH", *s) for s in suites)
            + b"\x00" + bytes([len(name)]) + name + struct.pack(">H", 0))
    return struct.pack(">HH", version, len(body)) + body


def _list(*configs):
    body = b"".join(configs)
    return struct.pack(">H", len(body)) + body


def _https(params: dict[int, bytes], priority=1, target=b"\x00"):
    return struct.pack(">H", priority) + target + b"".join(
        struct.pack(">HH", key, len(value)) + value for key, value in sorted(params.items())
    )


def test_the_cloudflare_config_reads_as_x25519_with_hkdf_sha256_and_aes_128_gcm():
    configs, skipped = ech_configs(CLOUDFLARE)
    assert skipped == []
    assert configs == [
        EchConfig(config_id=0x66, kem=0x0020, suites=((0x0001, 0x0001),), public_name="cloudflare-ech.com")
    ]


def test_every_config_and_every_suite_is_read():
    configs, _ = ech_configs(_list(_config(0x0051, ((3, 2), (1, 3))), _config(0x0020, ((1, 1),))))
    assert [(c.kem, c.suites) for c in configs] == [(0x0051, ((3, 2), (1, 3))), (0x0020, ((1, 1),))]


def test_a_config_of_another_version_is_skipped_and_named():
    configs, skipped = ech_configs(_list(_config(version=0xFE0A), _config(0x0011)))
    assert [c.kem for c in configs] == [0x0011] and skipped == [0xFE0A]


def test_the_ech_parameter_is_found_in_an_https_record():
    rdata = _https({1: b"\x02h2", ECH_PARAM: CLOUDFLARE, 4: b"\x68\x12\x00\x01"})
    assert svc_params(rdata)[ECH_PARAM] == CLOUDFLARE


def test_an_alias_record_has_no_params():
    assert svc_params(struct.pack(">H", 0) + b"\x07example\x03com\x00") == {}


@pytest.mark.parametrize("data", [
    CLOUDFLARE[:-1],                                   # cut short
    CLOUDFLARE + b"\x00",                              # more than the list says
    _list(_config(suites=())),                         # no cipher suite
    b"",
])
def test_a_broken_config_list_raises(data):
    with pytest.raises(ValueError):
        ech_configs(data)


@pytest.mark.parametrize("rdata", [
    b"\x00",                                           # no priority
    struct.pack(">H", 1) + b"\xc0\x0c",                # a compressed target name
    struct.pack(">H", 1) + b"\x00" + struct.pack(">HH", ECH_PARAM, 50) + b"short",
])
def test_a_broken_https_record_raises(rdata):
    with pytest.raises(ValueError):
        svc_params(rdata)


def test_noise_raises_value_error_or_reads_and_never_hangs():
    random.seed(18)
    for _ in range(2000):
        noise = os.urandom(random.randrange(0, 120))
        for reader in (ech_configs, svc_params):
            with contextlib.suppress(ValueError):
                reader(noise)


# --------------------------------------------------------------------------------------
# Reading a domain's ECH configs, and what NCS-2 makes of them (R18)
# --------------------------------------------------------------------------------------

DOMAIN = "example.test"


def _observe_ech(monkeypatch, answer, resolver_says=True):
    asked = []

    async def query(name, rtype, server, timeout, dnssec_ok=False):
        assert (name, rtype) == (DOMAIN, TYPES["HTTPS"])
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def resolver_returns():
        asked.append(True)
        return resolver_says

    monkeypatch.setattr(dns_client, "query", query)
    observation = DomainObservation(domain=DOMAIN)
    error = asyncio.run(domain_probe.observe_ech(observation, DOMAIN, "192.0.2.53", 1.0, resolver_returns))
    return observation, error, asked


def _https_answer(*config_lists, rcode=0):
    return Answer(rcode, [Record(DOMAIN, TYPES["HTTPS"], _https({ECH_PARAM: config} if config else {1: b"\x02h2"}))
                          for config in config_lists])


def test_the_configs_of_every_https_record_are_read(monkeypatch):
    observation, error, asked = _observe_ech(monkeypatch, _https_answer(CLOUDFLARE, _list(_config(0x0051, ((2, 2),)))))
    assert error is None and "ech" in observation.observed and asked == []
    assert [config.kem for config in observation.ech_configs] == [0x0020, 0x0051]


@pytest.mark.parametrize(("resolver_says", "why"), [
    (True, "no ECH config published"),
    (None, "no ECH config published"),
    (False, "no HTTPS record returned, and none for cloudflare.com either"),
])
def test_no_https_record_is_not_observed_and_says_why(monkeypatch, resolver_says, why):
    for answer in (Answer(0), Answer(3)):
        observation, error, asked = _observe_ech(monkeypatch, answer, resolver_says)
        assert "ech" not in observation.observed and observation.ech_not_observed == why
        assert error is None and asked == [True]


@pytest.mark.parametrize("resolver_says", [True, None, False])
def test_an_https_record_without_ech_needs_no_resolver_check(monkeypatch, resolver_says):
    # The record itself shows the resolver returns HTTPS records.
    observation, error, asked = _observe_ech(monkeypatch, _https_answer(None), resolver_says)
    assert observation.ech_not_observed == "no ECH config published"
    assert error is None and asked == []


@pytest.mark.parametrize(("answer", "why", "error"), [
    (_https_answer(_list(_config(version=0xFE0A))), "ECH config version 0xFE0A is not one PQScan reads", None),
    (_https_answer(CLOUDFLARE[:-3]), "the ECH config could not be read", None),
    (Answer(2), "the resolver returned SERVFAIL", None),
    (TimeoutError("slow"), "DNS lookup failed", f"DNS {DOMAIN} HTTPS: TimeoutError: slow"),
])
def test_what_cannot_be_read_is_not_observed(monkeypatch, answer, why, error):
    observation, returned, _ = _observe_ech(monkeypatch, answer)
    assert "ech" not in observation.observed and observation.ech_configs == []
    assert observation.ech_not_observed == why and returned == error


def _row(monkeypatch, profile, observation, level=None):
    asked = {}

    async def fake(domain, timeout, wanted=None, server=None, resolver_checks=None):
        asked["wanted"] = wanted
        return observation

    monkeypatch.setattr(probes, "probe_domain", fake)
    context = probes.ProbeContext(engine=RuleEngine(profile))
    target = Target(hostname=DOMAIN, port=0, protocol="domain", classification=level)
    return asyncio.run(probes.probe_domain_target(target, context)), asked


def _seen(*configs):
    return DomainObservation(domain=DOMAIN, ech_configs=list(configs), observed={"ech"})


X25519 = EchConfig(config_id=1, kem=0x0020, suites=((1, 1), (1, 3)), public_name="cdn.example")
HYBRID = EchConfig(config_id=2, kem=0x0051, suites=((2, 2),), public_name="cdn.example")


def test_ncs2_names_a_kem_it_does_not_accept(monkeypatch):
    finding, asked = _row(monkeypatch, "nca_ncs2", _seen(X25519))
    assert "ech" in asked["wanted"]
    assert [item for item in finding.validation_failures if item.startswith("hpke")] == [
        "hpke_kem_not_accepted (NCS2-3-7-2-1): DHKEM(X25519, HKDF-SHA256)"
    ]
    assert finding.observations["ech_kems"] == ["DHKEM(X25519, HKDF-SHA256)"]
    assert finding.observations["ech_suites"] == ["HKDF-SHA256 with AES-128-GCM", "HKDF-SHA256 with ChaCha20Poly1305"]
    assert finding.observations["ech_public_names"] == ["cdn.example"]


def test_ncs2_judges_every_config_on_offer(monkeypatch):
    finding, _ = _row(monkeypatch, "nca_ncs2", _seen(HYBRID, X25519))
    assert [item for item in finding.validation_failures if item.startswith("hpke")] == [
        "hpke_kem_not_accepted (NCS2-3-7-2-1): DHKEM(X25519, HKDF-SHA256)"
    ]
    clean, _ = _row(monkeypatch, "nca_ncs2", _seen(HYBRID))
    assert not [item for item in clean.rule_findings if "hpke" in item or "ech (" in item]


def test_ncs2_reads_the_lists_at_the_targets_level(monkeypatch):
    config = EchConfig(config_id=3, kem=0x0051, suites=((1, 1), (2, 2), (1, 3)), public_name="cdn.example")
    basic, _ = _row(monkeypatch, "nca_ncs2", _seen(config))
    advanced, _ = _row(monkeypatch, "nca_ncs2", _seen(config), level="advanced")
    assert not [item for item in basic.validation_failures if item.startswith("hpke")]
    assert [item for item in advanced.validation_failures if item.startswith("hpke")] == [
        "hpke_kdf_not_accepted (NCS2-3-7-2-1): HKDF-SHA256, HKDF-SHA384",
        "hpke_aead_not_accepted (NCS2-3-7-2-1): AES-128-GCM",
    ]


@pytest.mark.parametrize(("level", "refused"), [(None, []), ("advanced", ["HKDF-SHA256", "HKDF-SHA384"])])
def test_ncs2_takes_the_kdf_hashes_from_the_hash_table(monkeypatch, level, refused):
    # verify: HKDF-SHA256, HKDF-SHA384 and HKDF-SHA512 at basic; HKDF-SHA512 alone at advanced,
    # since HPKE has it and NCS2-2-3-1-2 footnote 4 does not apply (reading three).
    config = EchConfig(config_id=3, kem=0x0051, suites=((1, 3), (2, 2), (3, 2)), public_name="cdn.example")
    finding, _ = _row(monkeypatch, "nca_ncs2", _seen(config), level=level)
    assert [item for item in finding.validation_failures if item.startswith("hpke")] == (
        [f"hpke_kdf_not_accepted (NCS2-3-7-2-1): {', '.join(refused)}"] if refused else []
    )


def test_an_identifier_the_registry_does_not_have_is_named_and_not_accepted(monkeypatch):
    finding, _ = _row(monkeypatch, "nca_ncs2", _seen(EchConfig(4, 0x7777, ((2, 2),), "cdn.example")))
    assert "hpke_kem_not_accepted (NCS2-3-7-2-1): number 0x7777" in finding.validation_failures


def test_hpke_findings_keep_their_advice_and_carry_no_points(monkeypatch):
    # ECH hides the name of the site a client asks for; it is not authentication. With points, a
    # site that turned ECH on with X25519 would score worse than one with no ECH (Nayef, 2026-12-17).
    engine = RuleEngine("nca_ncs2")
    with_ech, _ = _row(monkeypatch, "nca_ncs2", DomainObservation(
        domain=DOMAIN, ech_configs=[X25519], observed={"ech", "hsts"}))
    without, _ = _row(monkeypatch, "nca_ncs2", DomainObservation(
        domain=DOMAIN, ech_not_observed="no ECH config published", observed={"hsts"}))
    for finding in (with_ech, without):
        Scorer(engine).calculate_scores(finding, {}, engine)
    assert with_ech.authentication_score == without.authentication_score == 20
    assert "hpke_kem_not_accepted (NCS2-3-7-2-1): DHKEM(X25519, HKDF-SHA256) (+0)" in with_ech.authentication_explanation
    assert "hsts_absent (NCS2-4-3-2-3) (+20)" in with_ech.authentication_explanation
    assert any(item.trigger.startswith("hpke_kem_not_accepted") for item in actions_for(with_ech, engine))


CLASSICAL_NOTE = "hpke_kem_classical_only (NCS2-2-5-1, informational)"
P384 = EchConfig(config_id=5, kem=0x0011, suites=((2, 2),), public_name="cdn.example")
P521 = EchConfig(config_id=7, kem=0x0012, suites=((3, 2),), public_name="cdn.example")
HYBRID_ADVANCED = EchConfig(config_id=8, kem=0x0051, suites=((3, 2),), public_name="cdn.example")


@pytest.mark.parametrize(("configs", "refused"), [
    ((P384,), {"basic": [], "advanced": ["DHKEM(P-384, HKDF-SHA384)"]}),
    ((P521,), {"basic": [], "advanced": []}),
    ((HYBRID_ADVANCED,), {"basic": [], "advanced": []}),
])
def test_ncs2_takes_p384_out_of_hpke_at_advanced_and_keeps_the_hybrid(monkeypatch, configs, refused):
    # Reading three: HPKE has DHKEM on P-521 and X448, so NCS2-2-4-3-1 footnote 8 does not keep
    # DHKEM(P-384) at advanced; it has no ML-KEM-1024 hybrid on an advanced curve, so the
    # footnote keeps MLKEM1024-P384.
    for level in ("basic", "advanced"):
        finding, _ = _row(monkeypatch, "nca_ncs2", _seen(*configs), level=None if level == "basic" else level)
        assert [item for item in finding.validation_failures if item.startswith("hpke_kem_not_accepted")] == [
            f"hpke_kem_not_accepted (NCS2-3-7-2-1): {name}" for name in refused[level]
        ]


@pytest.mark.parametrize(("configs", "note"), [
    ((P384,), f"{CLASSICAL_NOTE}: DHKEM(P-384, HKDF-SHA384)"),
    ((X25519,), f"{CLASSICAL_NOTE}: DHKEM(X25519, HKDF-SHA256)"),
    ((P384, X25519), f"{CLASSICAL_NOTE}: DHKEM(P-384, HKDF-SHA384), DHKEM(X25519, HKDF-SHA256)"),
    ((HYBRID, P384), None),
    ((EchConfig(6, 0x647A, ((2, 2),), "cdn.example"),), None),
    ((EchConfig(4, 0x7777, ((2, 2),), "cdn.example"), P384), None),
])
def test_ncs2_notes_ech_whose_kems_are_all_classical(monkeypatch, configs, note):
    # NCS2-2-5-1. A client that has a post-quantum KEM picks that config, so one is enough; X-Wing
    # is one. A KEM the registry does not name is not known to be classical (Review, 2026-12-18).
    for level in (None, "advanced"):
        finding, _ = _row(monkeypatch, "nca_ncs2", _seen(*configs), level=level)
        notes = [item for item in finding.rule_findings if item.startswith("hpke_kem_classical_only")]
        assert notes == ([note] if note else [])
        assert not [item for item in finding.validation_failures if item.startswith("hpke_kem_classical_only")]


def test_classical_ech_is_a_note_with_advice_after_the_rows_breaches(monkeypatch):
    # A TLS server on P-384 alone is classical only: no breach and no finding. ECH on P-384 alone
    # gets the same (Review, 2026-12-18), and its advice is priority 3, after the breaches on the
    # domain row (Nayef, 2026-12-18).
    engine = RuleEngine("nca_ncs2")
    with_ech, _ = _row(monkeypatch, "nca_ncs2", DomainObservation(
        domain=DOMAIN, ech_configs=[P384], observed={"ech", "hsts"}, hsts="max-age=1", hsts_max_age=1))
    Scorer(engine).calculate_scores(with_ech, {}, engine)
    assert with_ech.validation_failures == []
    assert with_ech.authentication_score == 0
    ech_advice = [item for item in actions_for(with_ech, engine) if item.trigger.startswith("hpke_kem_classical_only")]
    assert [item.priority for item in ech_advice] == [3]
    assert "MLKEM1024-P384" in ech_advice[0].action

    advanced, _ = _row(monkeypatch, "nca_ncs2", DomainObservation(
        domain=DOMAIN, ech_configs=[P384], observed={"ech", "hsts"}, hsts="max-age=1", hsts_max_age=1),
        level="advanced")
    advanced_advice = [
        item for item in actions_for(advanced, engine)
        if item.trigger.startswith("hpke_kem_classical_only")
    ]
    assert len(advanced_advice) == 1
    assert (
        "At advanced, drop that config; a classical fallback there must use"
        in advanced_advice[0].action
    )
    assert "MLKEM1024-P384" in advanced_advice[0].action
    assert "DHKEM(P-521, HKDF-SHA512)" in advanced_advice[0].action
    assert "DHKEM(X448, HKDF-SHA512)" in advanced_advice[0].action

    breaches, _ = _row(monkeypatch, "nca_ncs2", DomainObservation(domain=DOMAIN, ech_configs=[X25519], observed={"ech", "hsts"}))
    triggers = [item.trigger for item in actions_for(breaches, engine)]
    assert triggers[-1].startswith("hpke_kem_classical_only"), triggers
    assert {"hsts_absent", "hpke_kem_not_accepted"} <= {engine.without_reference(item) for item in triggers[:-1]}


@pytest.mark.parametrize(("required", "failed"), [(True, True), (False, False), (None, False)])
def test_post_quantum_required_makes_classical_ech_a_breach_a_note_or_nothing(required, failed):
    engine = RuleEngine("nca_ncs2")
    ech = engine.rules["domain"]["ech"]
    if required is None:
        ech.pop("post_quantum_required")
    else:
        ech["post_quantum_required"] = required
    failures: list[str] = []
    findings: list[str] = []
    probes._judge_ech(_seen(P384), engine, failures.append, findings)
    named = [item for item in failures + findings if item.startswith("hpke_kem_classical_only")]
    assert bool([item for item in failures if item in named]) is failed
    assert len(named) == (0 if required is None else 1)


def test_the_left_out_line_says_what_happened():
    check = rule_files.resolver_checks()["https_records"]
    assert check["left_out"] == "cloudflare.com returned no HTTPS record; HTTPS-record cases left out"
    assert "hides" not in check["says"] and "doesn't return" not in check["says"]


def test_no_ech_config_is_a_line_and_never_a_breach(monkeypatch):
    observation = DomainObservation(domain=DOMAIN, ech_not_observed="no ECH config published", observed={"hsts"},
                                    hsts="max-age=1", hsts_max_age=1)
    finding, _ = _row(monkeypatch, "nca_ncs2", observation)
    assert "ech (NCS2-3-7-2) (not observed: no ECH config published)" in finding.rule_findings
    assert not [item for item in finding.validation_failures if "ech" in item or "hpke" in item]
    assert "ech_kems" not in finding.observations


def test_the_ism_does_not_ask_for_ech_or_report_it(monkeypatch):
    finding, asked = _row(monkeypatch, "asd_ism", _seen(X25519))
    assert "ech" not in asked["wanted"]
    assert not [item for item in finding.rule_findings if "hpke" in item or "ech (" in item]
    assert "ech_kems" not in finding.observations


def test_every_accepted_name_is_an_iana_hpke_name():
    names = rule_files.common()["hpke_names"]
    for profile in rule_files.available_profiles():
        engine = RuleEngine(profile)
        for level in [None, *engine.rules["profile"]["levels"]]:
            block = (engine.at(level).rules.get("domain") or {}).get("ech") or {}
            for table in ("kems", "kdfs", "aeads"):
                assert set(block.get(f"accepted_{table}") or []) <= set(names[table].values())


def test_a_misspelt_kem_stops_the_load(tmp_path, monkeypatch):
    import shutil

    rules = tmp_path / "rules"
    shutil.copytree(rule_files.RULES_DIR, rules, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(rule_files, "RULES_DIR", rules)
    rule_files.common.cache_clear()
    path = rules / "nca_ncs2.yaml"
    text = path.read_text(encoding="utf-8")
    old = '      - "MLKEM1024-P384"                                  # NCS2-2-5-2, NCS2-2-5-4\n'
    assert text.count(old) == 1
    path.write_text(text.replace(old, '      - "ML-KEM-1024-P384"\n'), encoding="utf-8")
    try:
        with pytest.raises(rule_files.ProfileError, match="ML-KEM-1024-P384 is not an IANA name"):
            RuleEngine("nca_ncs2")
    finally:
        rule_files.common.cache_clear()


def test_the_https_resolver_check_is_asked_only_when_no_config_is_seen(monkeypatch):
    checks = []

    async def check(name, server, timeout, cache):
        checks.append(name)
        return True

    async def query(name, rtype, server, timeout, dnssec_ok=False):
        return _https_answer(CLOUDFLARE)

    monkeypatch.setattr(domain_probe, "cached_resolver_check", check)
    monkeypatch.setattr(dns_client, "query", query)
    observation = asyncio.run(domain_probe.probe_domain(DOMAIN, 1.0, {"ech"}, "192.0.2.53"))
    assert "ech" in observation.observed and checks == []


def test_the_ncs2_ech_case_checks_that_a_kem_is_reported_not_which():
    from pqc_scan.selftest import load_cases

    cases = [case for case in load_cases("nca_ncs2") if case["name"].startswith("ECH")]
    assert [(case["host"], case["port"], case["needs"], case["expect"]["observed"]) for case in cases] == [
        ("crypto.cloudflare.com", 0, ["https_records"], ["ech_kems"])
    ]
    assert "findings" not in cases[0]["expect"]
    ism = [case for case in load_cases("asd_ism") if case["name"].startswith("ECH")]
    assert [case["host"] for case in ism] == ["crypto.cloudflare.com"] and "hpke_" in ism[0]["expect"]["absent"]
