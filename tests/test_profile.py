"""The line between a profile and the shared wire facts.

A profile holds one standard's positions. common.yaml holds what no standard changes: what a
TLS group is called, its codepoint, what a real client offers. These tests pin that split,
because it is what stops a second profile from moving the first one's results.
"""
import asyncio

import pytest

from pqc_scan import collectors, profile
from pqc_scan.collectors import NativeTLSCollector
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.tls_probe import ProbeResult, default_client_groups, tls_groups


def test_codepoints_are_quoted_hex_and_read_as_numbers():
    raw = profile.common()["tls_groups"]
    assert all(isinstance(code, str) and code.startswith("0x") for code in raw.values())
    assert tls_groups()["X25519MLKEM768"] == 0x11EC
    assert tls_groups()["secp256r1"] == 0x0017


def test_the_default_offer_only_names_groups_with_a_codepoint():
    assert set(default_client_groups()) <= set(tls_groups())


@pytest.mark.parametrize(("name", "expected"), [
    ("X25519MLKEM768", True), ("MLKEM1024", True), ("mlkem768x25519-sha256", True),
    ("ML-KEM-768", True), ("x25519kyber768draft00", True),
    ("x25519", False), ("secp384r1", False), ("sntrup761x25519-sha512", False),
    ("", False), (None, False),
])
def test_post_quantum_is_read_from_the_name_not_from_a_profile(name, expected):
    assert profile.is_post_quantum(name) is expected


def test_the_ism_probes_every_group_in_the_registry_in_registry_order():
    """Moving the codepoints out of the ISM profile must not change what an ISM scan sends."""
    assert RuleEngine("asd_ism").probe_groups() == list(tls_groups())


def test_a_profile_is_only_asked_about_groups_it_classifies():
    """A codepoint added for one standard must not reach a scan under another."""
    engine = RuleEngine("asd_ism")
    engine.rules = {**engine.rules, "key_exchange_groups": {
        "APPROVED": ["SecP384r1MLKEM1024"], "NOT_APPROVED": ["x25519", "rsa_kx"],
    }}
    # Registry order, and rsa_kx is left out because it has no codepoint to offer.
    assert engine.probe_groups() == ["x25519", "SecP384r1MLKEM1024"]


def test_the_collector_tries_only_the_groups_it_was_given(monkeypatch):
    asked: list[list[str] | None] = []

    async def fake_enumerate(*args, groups=None, **kwargs):
        asked.append(groups)
        return [ProbeResult(group, "supported", "server_hello") for group in groups or []]

    monkeypatch.setattr(collectors, "enumerate_groups", fake_enumerate)
    collector = NativeTLSCollector(groups=["x25519", "SecP384r1MLKEM1024"])
    assert collector.pq_groups == ["SecP384r1MLKEM1024"]

    supported, status, _ = asyncio.run(
        collector.probe_pq_groups(Target(hostname="example.test"), "TLSv1.3", "x25519", None)
    )
    assert asked == [["x25519", "SecP384r1MLKEM1024"]]
    assert (supported, status) == (["SecP384r1MLKEM1024"], "supported")


# --------------------------------------------------------------------------------------
# A profile names its own scoring file
# --------------------------------------------------------------------------------------

@pytest.fixture
def rules_copy(tmp_path, monkeypatch):
    """A private copy of the rules folder, so a test can change a rule file safely."""
    import shutil

    target = tmp_path / "rules"
    shutil.copytree(profile.RULES_DIR, target, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(profile, "RULES_DIR", target)
    profile.common.cache_clear()
    yield target
    profile.common.cache_clear()


def _rewrite(path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"{old!r} should appear once in {path.name}"
    path.write_text(text.replace(old, new), encoding="utf-8")


def test_the_ism_scores_with_the_file_it_names():
    from pqc_scan.scoring import Scorer

    engine = RuleEngine("asd_ism")
    assert engine.rules["profile"]["files"]["scoring"] == "scoring.yaml"
    assert Scorer(engine).weights is engine.scoring
    assert engine.scoring["confidentiality"]["cap"] == 100


def test_a_profile_scores_with_its_own_weights(rules_copy):
    """Two standards weigh the same finding differently, so the weights follow the profile."""
    from pqc_scan.scoring import Scorer

    other = (rules_copy / "scoring.yaml").read_text(encoding="utf-8")
    (rules_copy / "other.scoring.yaml").write_text(
        other.replace("no_pq_group_offered: 20", "no_pq_group_offered: 7"), encoding="utf-8"
    )
    _rewrite(rules_copy / "asd_ism.yaml", 'scoring: "scoring.yaml"', 'scoring: "other.scoring.yaml"')

    engine = RuleEngine("asd_ism")
    assert Scorer(engine).weights["confidentiality"]["no_pq_group_offered"] == 7


@pytest.mark.parametrize("bad", ["../scoring.yaml", "sub/scoring.yaml", "/etc/passwd", "missing.yaml", ""])
def test_a_scoring_file_name_cannot_leave_the_rules_folder(rules_copy, bad):
    _rewrite(rules_copy / "asd_ism.yaml", 'scoring: "scoring.yaml"', f'scoring: "{bad}"')
    with pytest.raises(profile.ProfileError):
        RuleEngine("asd_ism")


# --------------------------------------------------------------------------------------
# A rule file that breaks the contract is refused, with the line it is on
# --------------------------------------------------------------------------------------

def _load_error(rules_copy) -> str:
    with pytest.raises(profile.ProfileError) as caught:
        RuleEngine("asd_ism")
    return str(caught.value)


def test_a_bare_null_in_an_algorithm_list_stops_the_load(rules_copy):
    """The bug this whole check exists for: `null` parsed as nothing and the no-encryption
    check went quiet. It must now fail loudly, naming the place."""
    _rewrite(rules_copy / "asd_ism.yaml", '"NO_ENCRYPTION": ["null", "export"]', '"NO_ENCRYPTION": [null, "export"]')
    message = _load_error(rules_copy)
    assert "tls.symmetric.NO_ENCRYPTION[0]" in message
    assert "expected a string, found a null" in message


@pytest.mark.parametrize(("old", "new", "expected"), [
    # A YAML keyword where a name belongs.
    ('- "2.0"                             # ISM-1506', "- 2.0", "found a decimal number"),
    ('approved_versions: ["TLSv1.3"]', "approved_versions: [no]", "found a true or false"),
    # A date written bare is not text any more.
    ('last_reviewed: "2026-09-20"', "last_reviewed: 2026-09-20", "found a date"),
    # A number written as text where a number belongs.
    ("minimum_bits: 2048                  # ISM-0476 (NC, OS, P)", 'minimum_bits: "2048"', "expected a whole number"),
])
def test_a_value_of_the_wrong_type_stops_the_load(rules_copy, old, new, expected):
    text = (rules_copy / "asd_ism.yaml").read_text(encoding="utf-8")
    # The fixtures above quote the file as it is written; fall back to a looser match so a
    # reflowed comment does not silently skip the case.
    if old not in text:
        pytest.fail(f"{old!r} is no longer in asd_ism.yaml; update this test")
    (rules_copy / "asd_ism.yaml").write_text(text.replace(old, new, 1), encoding="utf-8")
    assert expected in _load_error(rules_copy)


def test_an_unknown_key_stops_the_load(rules_copy):
    """A misspelt key is read by nobody, so the rule it meant to set would never run."""
    _rewrite(rules_copy / "asd_ism.yaml", '  approved_versions: ["TLSv1.3"]', '  aproved_versions: ["TLSv1.3"]')
    message = _load_error(rules_copy)
    assert "tls.aproved_versions" in message and "unknown key" in message


def test_a_key_written_twice_stops_the_load(rules_copy):
    path = rules_copy / "asd_ism.yaml"
    path.write_text(path.read_text(encoding="utf-8") + '\nhashes:\n  "APPROVED": ["sha512"]\n', encoding="utf-8")
    assert "written twice" in _load_error(rules_copy)


def test_a_missing_block_stops_the_load(rules_copy):
    _rewrite(rules_copy / "asd_ism.yaml", "\nhashes:\n", "\nhashes_renamed:\n")
    message = _load_error(rules_copy)
    assert "hashes: required, but missing" in message


def test_a_missing_weight_stops_the_load(rules_copy):
    """A weight that is not there must never be read as zero."""
    _rewrite(rules_copy / "scoring.yaml", "  validation_failure_cap: 60\n", "")
    assert "authentication.validation_failure_cap: required, but missing" in _load_error(rules_copy)


def test_a_newer_contract_version_is_refused(rules_copy):
    _rewrite(rules_copy / "asd_ism.yaml", 'spec: "1" ', 'spec: "2" ')
    assert "contract version '2'" in _load_error(rules_copy)


def test_the_unused_keys_are_gone_from_the_ism_profile():
    """They named checks no code ran. A profile must not claim a check that never runs."""
    tls = RuleEngine("asd_ism").rules["tls"]
    for key in ("disable_compression", "require_ephemeral_key_exchange",
                "require_perfect_forward_secrecy", "require_sha2_certificates"):
        assert key not in tls
    assert tls["required_cipher_family"] == "AES-GCM"


# --------------------------------------------------------------------------------------
# The offline checks run for every profile, and each profile brings its own references
# --------------------------------------------------------------------------------------

def test_every_installed_profile_is_checked():
    from pqc_scan import checks

    assert profile.available_profiles() == ["asd_ism"]
    results = checks.run_offline_checks()
    assert all(item.ok for item in results), [(item.name, item.detail) for item in results if not item.ok]
    assert {item.profile for item in results} == {"", "asd_ism"}


def test_a_second_profile_is_found_and_checked_with_no_code_change(rules_copy):
    """The point of the whole exercise: a profile is a file, and adding one needs no code."""
    from pqc_scan import checks

    text = (rules_copy / "asd_ism.yaml").read_text(encoding="utf-8")
    (rules_copy / "second.yaml").write_text(text.replace('name: "asd_ism"', 'name: "second"'), encoding="utf-8")

    assert profile.available_profiles() == ["asd_ism", "second"]
    results = checks.run_offline_checks()
    assert {item.profile for item in results} == {"", "asd_ism", "second"}
    # With two profiles a reader has to be told which one a line is about.
    assert any(item.name.endswith("[second]") for item in results)


def test_a_reference_that_is_not_in_the_list_fails(rules_copy):
    from pqc_scan import checks

    path = rules_copy / "asd_ism.yaml"
    path.write_text(path.read_text(encoding="utf-8") + "\n# see ISM-9999\n", encoding="utf-8")
    result = checks.check_references("asd_ism")
    assert not result.ok and "ISM-9999" in result.detail


def test_a_profile_is_checked_against_its_own_reference_list(rules_copy):
    """Each standard numbers things its own way, so the pattern and the list are the profile's."""
    from pqc_scan import checks

    (rules_copy / "sections.txt").write_text("# test list\nNCS-2 4-3-1\ttitle\n", encoding="utf-8")
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    text = text.replace('file: "ism_controls.txt"', 'file: "sections.txt"')
    text = text.replace('pattern: "ISM-\\\\d{4}"', 'pattern: "NCS-2 \\\\d+(?:-\\\\d+)+"')
    path.write_text(text + "\n# NCS-2 4-3-1 is in the list, NCS-2 9-9-9 is not\n", encoding="utf-8")

    result = checks.check_references("asd_ism")
    assert not result.ok
    assert "NCS-2 9-9-9" in result.detail and "NCS-2 4-3-1" not in result.detail


def test_an_unquoted_string_is_reported_with_its_line(rules_copy):
    from pqc_scan import checks

    _rewrite(rules_copy / "asd_ism.yaml", '- "MLKEM1024" ', "- MLKEM1024 ")
    result = checks.check_strings_quoted("asd_ism")
    assert not result.ok and "'MLKEM1024' is not quoted" in result.detail
    # It still loads: quoting is a writing rule, a wrong type is the hard stop.
    assert RuleEngine("asd_ism").classify_key_exchange("MLKEM1024").value == "APPROVED"
