"""The line between a profile and the shared wire facts.

A profile holds one standard's positions. common.yaml holds what no standard changes: what a
TLS group is called, its codepoint, what a real client offers. These tests pin that split,
because it is what stops a second profile from moving the first one's results.
"""
import asyncio
import datetime
import logging
import re
from pathlib import Path

import pytest

from pqc_scan import collectors, profile, schema, tls_probe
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


@pytest.mark.parametrize(("name", "codepoint", "version"), [
    ("brainpoolP384r1", 0x001B, "TLSv1.2"),
    ("brainpoolP512r1", 0x001C, "TLSv1.2"),
    ("brainpoolP384r1tls13", 0x0020, "TLSv1.3"),
    ("brainpoolP512r1tls13", 0x0021, "TLSv1.3"),
])
def test_brainpool_group_codepoints_aliases_and_versions(name, codepoint, version):
    assert tls_groups()[name] == codepoint
    assert profile.canonical_group(name.lower()) == name
    assert profile.tls_group_names_for_version([name], version) == [name]
    other_version = "TLSv1.3" if version == "TLSv1.2" else "TLSv1.2"
    assert profile.tls_group_names_for_version([name], other_version) == []


def test_the_ism_probes_every_classified_group_in_registry_order():
    """Unclassified codepoints are not offered just because they are in the shared registry."""
    engine = RuleEngine("asd_ism")
    classified = {
        str(group).strip().lower()
        for groups in engine.rules["key_exchange_groups"].values()
        for group in groups or []
    }
    assert engine.probe_groups() == [
        name for name in tls_groups() if name.lower() in classified
    ]
    assert not any(name.startswith("brainpool") for name in engine.probe_groups())


def test_ncs2_adds_brainpool_groups_to_the_end_of_each_version_offer():
    engine = RuleEngine("nca_ncs2")
    groups = engine.probe_groups()
    tls12 = tls_probe._client_hello_group_codes(groups, "TLSv1.2")
    tls13 = tls_probe._client_hello_group_codes(groups, "TLSv1.3")

    assert tls12[-2:] == [0x001B, 0x001C]
    assert tls13[-2:] == [0x0020, 0x0021]
    assert not {0x0020, 0x0021} & set(tls12)
    assert not {0x001B, 0x001C} & set(tls13)


def test_ncs2_offer_does_not_change_the_ism_default_offer(monkeypatch):
    shared_defaults = profile.default_client_groups()
    assert profile.default_client_groups() is not shared_defaults
    monkeypatch.setattr(tls_probe, "default_client_groups", lambda: shared_defaults)
    codes = tls_groups()

    ncs2_groups = RuleEngine("nca_ncs2").probe_groups()
    ism_groups = RuleEngine("asd_ism").probe_groups()
    ncs2_offer = tls_probe._client_hello_group_codes(ncs2_groups, "TLSv1.2")
    ism_offer = tls_probe._client_hello_group_codes(ism_groups, "TLSv1.2")

    assert ncs2_offer[-2:] == [0x001B, 0x001C]
    assert ism_offer == [codes[name] for name in shared_defaults]


@pytest.mark.parametrize(("version", "tls13"), [("TLSv1.2", False), ("TLSv1.3", True)])
def test_ism_client_hello_is_byte_identical_to_the_pre_brainpool_offer(monkeypatch, version, tls13):
    monkeypatch.setattr(tls_probe.os, "urandom", lambda length: bytes(length))
    codes = tls_groups()
    before = [codes[name] for name in default_client_groups() if name in codes]
    after = tls_probe._client_hello_group_codes(RuleEngine("asd_ism").probe_groups(), version)

    assert tls_probe._client_hello("example.test", after, tls13=tls13) == tls_probe._client_hello(
        "example.test", before, tls13=tls13,
    )


def test_ism_tls12_fallback_is_byte_identical_to_the_pre_brainpool_offer(monkeypatch):
    monkeypatch.setattr(tls_probe.os, "urandom", lambda length: bytes(length))
    sent: list[bytes] = []

    class Writer:
        def write(self, data: bytes) -> None:
            sent.append(data)

        async def drain(self) -> None:
            return None

    writer = Writer()

    async def fake_open_connection(*args, **kwargs):
        return object(), writer

    async def fake_read_record(reader):
        return 0x15, b""

    async def no_close_quietly(_writer):
        return None

    monkeypatch.setattr(tls_probe.asyncio, "open_connection", fake_open_connection)
    monkeypatch.setattr(tls_probe, "_read_record", fake_read_record)
    monkeypatch.setattr(tls_probe, "close_quietly", no_close_quietly)

    codes = tls_groups()
    brainpool_groups = {
        "brainpoolP384r1",
        "brainpoolP512r1",
        "brainpoolP384r1tls13",
        "brainpoolP512r1tls13",
    }
    pre_brainpool_codes = [
        code for name, code in codes.items() if name not in brainpool_groups
    ]
    expected = tls_probe._client_hello(
        "example.test", pre_brainpool_codes, tls13=False,
    )

    asyncio.run(tls_probe._probe_tls12(
        "example.test", 443, RuleEngine("asd_ism").probe_groups(), 1, None, None,
    ))

    assert sent == [expected]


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
    ('last_reviewed: "2026-12-16"', "last_reviewed: 2026-12-16", "found a date"),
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

def test_every_installed_profile_is_checked(caplog):
    from pqc_scan import checks

    # Whatever is installed: the ISM always, and any other profile that ships beside it.
    installed = profile.available_profiles()
    assert "asd_ism" in installed
    with caplog.at_level(logging.WARNING):
        results = checks.run_offline_checks()
    assert all(item.ok for item in results), [(item.name, item.detail) for item in results if not item.ok]
    assert {item.profile for item in results} == {"", *installed}
    # The checks score their own sample. A name in it that a profile does not know is a
    # fault in the sample, and it printed a warning a dozen times in every run.
    assert "Unrecognised" not in caplog.text


def test_a_second_profile_is_found_and_checked_with_no_code_change(rules_copy):
    """The point of the whole exercise: a profile is a file, and adding one needs no code."""
    from pqc_scan import checks

    installed = profile.available_profiles()
    text = (rules_copy / "asd_ism.yaml").read_text(encoding="utf-8")
    (rules_copy / "second.yaml").write_text(text.replace('name: "asd_ism"', 'name: "second"'), encoding="utf-8")

    assert profile.available_profiles() == sorted([*installed, "second"])
    results = checks.run_offline_checks()
    assert {item.profile for item in results} == {"", *installed, "second"}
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
    assert RuleEngine("asd_ism").classify_key_exchange("MLKEM1024") == "APPROVED"


# --------------------------------------------------------------------------------------
# The reference behind a finding comes from the profile, never from the code
# --------------------------------------------------------------------------------------

def test_a_finding_is_shown_with_the_reference_its_profile_gives():
    engine = RuleEngine("asd_ism")
    assert engine.cite("tls_version_not_approved") == "tls_version_not_approved (ISM-1139)"
    assert engine.cite("no_forward_secrecy") == "no_forward_secrecy (ISM-1372, ISM-1453)"
    assert engine.cite("dkim", "informational") == "dkim (ISM-0861, informational)"
    assert engine.cited("ipsec_dh_group") == " (ISM-0999)"


def test_a_finding_the_profile_does_not_cite_stands_alone():
    engine = RuleEngine("asd_ism")
    assert engine.cite("capability_exceeds_default_negotiation") == "capability_exceeds_default_negotiation"
    assert engine.cite("some_new_finding", "inconclusive") == "some_new_finding (inconclusive)"
    assert engine.cited("some_new_finding") == ""


@pytest.mark.parametrize(("label", "short"), [
    ("tls_version_not_approved (ISM-1139)", "tls_version_not_approved"),
    ("dmarc_policy_not_reject (ISM-1540): p=quarantine", "dmarc_policy_not_reject"),
    ("spf (ISM-0574) (not observed: DNS lookup failed)", "spf"),
    ("key_size_below_minimum (ISM-0472/0474/0475/0476)", "key_size_below_minimum"),
    # Brackets that are not a reference are left alone.
    ("key_size_below_preferred (informational)", "key_size_below_preferred (informational)"),
    ("expired", "expired"),
])
def test_a_label_is_cut_at_its_reference_and_nowhere_else(label, short):
    assert RuleEngine("asd_ism").without_reference(label) == short


def test_another_standard_cites_its_own_reference_with_no_code_change(rules_copy):
    """The same scan, the same finding key, a different number beside it."""
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    (rules_copy / "sections.txt").write_text("NCS-2 4-3-1\n", encoding="utf-8")
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    text = text.replace('file: "ism_controls.txt"', 'file: "sections.txt"')
    text = text.replace('pattern: "ISM-\\\\d{4}"', 'pattern: "NCS-2 \\\\d+(?:-\\\\d+)+"')
    text = text.replace('"tls_version_not_approved": "ISM-1139"', '"tls_version_not_approved": "NCS-2 4-3-1"')
    text = text.replace('  "cipher_not_aes_gcm": "ISM-1369"\n', "")
    path.write_text(text, encoding="utf-8")

    engine = RuleEngine("asd_ism")
    finding = HostFinding(
        target=Target(hostname="x.example"), tls_version="TLSv1.2",
        cipher_suite="TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", negotiated_group="secp256r1",
        pq_status="not_supported",
    )
    Scorer(engine).calculate_scores(finding, {}, engine)
    assert "tls_version_not_approved (NCS-2 4-3-1)" in finding.rule_findings
    # No entry in controls: the finding is still reported, without a reference.
    assert "cipher_not_aes_gcm" in finding.rule_findings
    assert engine.without_reference("tls_version_not_approved (NCS-2 4-3-1)") == "tls_version_not_approved"


def test_no_reference_number_is_written_in_a_string_in_the_code():
    """A reference in a string is a value from a standard living in Python. Comments and
    docstrings may explain where a rule came from; what the tool prints may not."""
    import ast
    import re
    from pathlib import Path

    patterns = [
        re.compile(RuleEngine(name).rules["profile"]["references"]["pattern"])
        for name in profile.available_profiles()
    ]
    package = Path(profile.__file__).resolve().parent
    offenders = []
    for path in sorted(package.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docstrings = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        }
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant) and isinstance(node.value, str)
                and id(node) not in docstrings
                and any(pattern.search(node.value) for pattern in patterns)
            ):
                offenders.append(f"{path.name}:{node.lineno} {node.value[:50]!r}")
    assert not offenders, offenders


# --------------------------------------------------------------------------------------
# Levels: a named set of tables that replace the base ones
# --------------------------------------------------------------------------------------

def test_a_target_with_no_level_gets_the_profile_default():
    engine = RuleEngine("asd_ism")
    target = Target(hostname="x.example")
    assert target.classification is None
    assert engine.for_target(target) is engine
    assert target.classification == "OS"


@pytest.mark.parametrize("level", ["TOP SECRET", "ts", "advanced", "X"])
def test_a_level_the_profile_does_not_have_is_an_error_not_a_default(level):
    """Judging a TOP SECRET system by the rules for a lower level would read as a pass."""
    with pytest.raises(profile.ProfileError, match="not one of the levels"):
        RuleEngine("asd_ism").for_target(Target(hostname="x.example", classification=level))


def test_a_level_replaces_only_the_tables_it_names():
    engine = RuleEngine("asd_ism")
    secret, top_secret = engine.at("S"), engine.at("TS")

    assert "certificates" not in engine.rules
    assert secret.rules["certificates"]["leaf"]["allowed_curves"] == ["secp256r1", "secp384r1", "p-521"]
    assert top_secret.rules["certificates"]["leaf"]["allowed_curves"] == ["secp384r1", "p-521"]
    # Everything the level did not name is the base table itself.
    assert secret.rules["public_key_algorithms"] is engine.rules["public_key_algorithms"]
    assert secret.scoring is engine.scoring
    assert secret.replaced == frozenset({
        "certificates", "key_sizes", "controls", "key_exchange_groups", "ssh", "ipsec", "hashes", "signature_patterns",
    })
    # Inside a protocol block only the key exchange table is the level's own.
    assert secret.rules["ssh"]["host_keys"] is engine.rules["ssh"]["host_keys"]
    assert secret.rules["ipsec"]["encryption"] is engine.rules["ipsec"]["encryption"]
    assert secret.rules["ipsec"]["pq_readiness"] is engine.rules["ipsec"]["pq_readiness"]


def test_a_level_that_changes_nothing_is_the_base_rules():
    engine = RuleEngine("asd_ism")
    assert engine.at("P") is engine and engine.at(None) is engine
    # Asking a level's view for another level starts again from the base.
    assert engine.at("S").at("TS") is engine.at("TS")
    assert engine.at("S").at("OS") is engine


def test_inside_a_protocol_block_a_level_replaces_one_table_and_keeps_the_rest(rules_copy):
    # At NC, a level the ISM does not change, so the test does not depend on what the ISM
    # says at S and TS.
    _rewrite(rules_copy / "asd_ism.yaml", "\nlevels:\n", '''
levels:
  "NC":
    tls:
      approved_versions: ["TLSv1.3", "TLSv9"]
    hashes:
      "APPROVED": ["sha512"]
''')
    engine = RuleEngine("asd_ism")
    view = engine.at("NC")
    # One key down inside tls: the version list is replaced, the cipher table is kept.
    assert view.rules["tls"]["approved_versions"] == ["TLSv1.3", "TLSv9"]
    assert view.rules["tls"]["symmetric"] is engine.rules["tls"]["symmetric"]
    # A top-level table is replaced whole. Nothing is inherited from the base table.
    assert view.rules["hashes"] == {"APPROVED": ["sha512"]}
    assert engine.rules["tls"]["approved_versions"] == ["TLSv1.3"]


def test_a_level_block_for_a_level_the_profile_does_not_list_is_refused(rules_copy):
    _rewrite(rules_copy / "asd_ism.yaml", 'levels: ["NC", "OS", "P", "S", "TS"]', 'levels: ["NC", "OS", "P", "S"]')
    with pytest.raises(profile.ProfileError, match="TS"):
        RuleEngine("asd_ism")


def test_a_certificate_is_judged_by_the_signature_table_of_the_targets_level(rules_copy):
    """The inventory classifies a certificate once, by the base tables. Where a level has
    its own signature table, the score must use that level's answer, not the stored one."""
    from pqc_scan.models import CertificateData

    _rewrite(rules_copy / "asd_ism.yaml", "\nlevels:\n", '''
levels:
  "NC":
    signature_patterns:
      - pattern: "sha256withrsa"
        classification: "NOT_APPROVED"
''')
    engine = RuleEngine("asd_ism")
    certificate = CertificateData(
        fingerprint_sha256="a", sig_algo="sha256WithRSAEncryption",
        sig_classification=engine.classify_signature("sha256WithRSAEncryption"),
    )
    assert engine.at("OS").certificate_signature_class(certificate) == "NOT_APPROVED_AFTER_2030"
    assert engine.at("NC").certificate_signature_class(certificate) == "NOT_APPROVED"


def test_scoring_marks_the_target_with_the_level_it_was_judged_at():
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    engine = RuleEngine("asd_ism")
    finding = HostFinding(target=Target(hostname="x.example"), not_testable_reason="timeout")
    Scorer(engine).calculate_scores(finding, {}, engine)
    assert finding.target.classification == "OS"


# --------------------------------------------------------------------------------------
# Classification and readiness names are the profile's own words
# --------------------------------------------------------------------------------------

def test_the_engine_reads_order_and_roles_from_the_profile():
    engine = RuleEngine("asd_ism")
    assert engine.classes == ["APPROVED", "TRANSITIONAL", "REVIEW", "NOT_APPROVED_AFTER_2030", "NOT_APPROVED"]
    assert (engine.best_class, engine.unknown_class, engine.worst_class) == ("APPROVED", "REVIEW", "NOT_APPROVED")
    assert [engine.severity(name) for name in engine.classes] == [0, 1, 2, 3, 4]
    assert engine.is_not_accepted("NOT_APPROVED") and not engine.is_not_accepted("NOT_APPROVED_AFTER_2030")
    # An algorithm nobody listed is the profile's "unknown", never the best.
    assert engine.classify_key_exchange("made-up-group") == "REVIEW"
    assert engine.severity("never-declared") == engine.severity("REVIEW")


def test_an_unknown_algorithm_is_preferred_to_a_rejected_one_but_to_nothing_else():
    """Severity says how bad a choice is. Preference says which of two we would rather a
    server made, and there an algorithm the standard does not know ranks below every one it
    places. The two orders differ on purpose."""
    engine = RuleEngine("asd_ism")
    by_preference = sorted(engine.classes, key=engine.preference)
    assert by_preference == ["APPROVED", "TRANSITIONAL", "NOT_APPROVED_AFTER_2030", "REVIEW", "NOT_APPROVED"]


def test_readiness_comes_from_the_classification_through_the_profile():
    engine = RuleEngine("asd_ism")
    assert engine.readiness_of("APPROVED") == "pure_pq_approved"
    assert engine.readiness_of("TRANSITIONAL") == "hybrid_transitional"
    assert {engine.readiness_of(name) for name in ("REVIEW", "NOT_APPROVED_AFTER_2030", "NOT_APPROVED")} == {"classical_only"}
    assert engine.readiness_of(None) == engine.classical_state == "classical_only"
    assert engine.is_post_quantum_state("hybrid_transitional")
    assert not engine.is_post_quantum_state("classical_only")
    assert not engine.is_post_quantum_state("unknown")


# Every ISM name, swapped for a word no code could know. If any line of the engine still
# depended on a spelling, the renamed profile would give a different answer. Each new word is
# as long as the one it replaces, so the terminal table keeps its column widths.
_RENAMED = {
    "APPROVED": "QQ_MEETS", "TRANSITIONAL": "QQ_INTERIM_Q", "REVIEW": "QQ_UNL",
    "NOT_APPROVED_AFTER_2030": "QQQ_SUNSETTING_AT_Q2030", "NOT_APPROVED": "QQQ_REJECTED",
    "pure_pq_approved": "qq_pq_final_zzzz", "hybrid_transitional": "qq_pq_interim_zzzzz",
    "classical_only": "qq_no_pq_zzzzz",
    # A cipher finding is named after its classification, so these follow the renaming.
    "symmetric_not_approved_after_2030": "symmetric_qqq_sunsetting_at_q2030",
    "symmetric_not_approved": "symmetric_qqq_rejected",
}
assert all(len(old) == len(new) for old, new in _RENAMED.items())


def test_renaming_every_classification_and_state_changes_nothing_but_the_names(rules_copy):
    """The proof that names are data. The same observations are scored under a copy of the
    ISM profile in which every classification and readiness name is a different word. Put
    the old words back in the output and it must match the ISM golden file exactly."""
    import importlib.util
    import sys
    from pathlib import Path

    spec = importlib.util.spec_from_file_location(
        "golden", Path(__file__).resolve().parent.parent / "tools" / "golden.py"
    )
    golden = importlib.util.module_from_spec(spec)
    sys.modules["golden"] = golden
    spec.loader.exec_module(golden)

    for name in ("asd_ism.yaml", "scoring.yaml"):
        text = (rules_copy / name).read_text(encoding="utf-8")
        for old, new in _RENAMED.items():
            text = text.replace(f'"{old}"', f'"{new}"')
        (rules_copy / name).write_text(text, encoding="utf-8")

    engine = RuleEngine("asd_ism")
    assert engine.classes == ["QQ_MEETS", "QQ_INTERIM_Q", "QQ_UNL", "QQQ_SUNSETTING_AT_Q2030", "QQQ_REJECTED"]

    payload, html = golden.build("asd_ism")
    stored = golden.json.loads(golden.paths("asd_ism")[0].read_text(encoding="utf-8"))

    def restore(text: str) -> str:
        for old, new in sorted(_RENAMED.items(), key=lambda pair: -len(pair[1])):
            text = text.replace(new, old)
            # SARIF also shows a finding name with spaces in place of underscores.
            text = text.replace(new.replace("_", " "), old.replace("_", " "))
            # The terminal table cuts a long name short and ends it with an ellipsis.
            for length in range(len(new) - 1, 3, -1):
                text = text.replace(new[:length] + "\u2026", old[:length] + "\u2026")
        return text

    assert restore(golden.render(payload)) == golden.render(stored)
    assert restore(html) == golden.paths("asd_ism")[1].read_text(encoding="utf-8")


@pytest.mark.parametrize(("old", "new", "expected"), [
    ('    role: "unknown"\n', "", 'exactly one must have role "unknown"'),
    ('    role: "not_accepted"\n', "", 'the last (worst) one must have role "not_accepted"'),
    ('    from: ["TRANSITIONAL"]', '    from: ["TRANSITIONALLY"]', "'TRANSITIONALLY' is not a declared classification"),
    ('    from: ["APPROVED"]', '    from: ["APPROVED", "TRANSITIONAL"]', "must be in exactly one state's `from` list"),
    ('  - name: "classical_only"\n    post_quantum: false', '  - name: "classical_only"\n    post_quantum: true', "exactly one state must have post_quantum: false"),
    ('  - name: "pure_pq_approved"', '  - name: "unknown"', "reserved for the engine"),
    ('    tone: "good"', '    tone: "green"', "tone must be one of"),
    ('"ML_KEM_1024": "pure_pq_approved"', '"ML_KEM_1024": "pure_pq"', "not a declared readiness state"),
    ('  "RSA": "NOT_APPROVED_AFTER_2030"          # ISM-0476, retires end of 2030', '  "RSA": "RETIRING"', "'RETIRING' is not a declared classification"),
])
def test_a_name_that_was_never_declared_stops_the_load(rules_copy, old, new, expected):
    """Used but not declared would otherwise be a KeyError mid-scan, or a rule that never matches."""
    _rewrite(rules_copy / "asd_ism.yaml", old, new)
    assert expected in _load_error(rules_copy)


def test_a_classification_with_no_weight_stops_the_load(rules_copy):
    path = rules_copy / "scoring.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count('    "REVIEW": 50\n') == 1
    path.write_text(text.replace('    "REVIEW": 50\n', ""), encoding="utf-8")
    assert "confidentiality.key_exchange: no weight for 'REVIEW'" in _load_error(rules_copy)


def test_a_band_rule_naming_an_unknown_state_stops_the_load(rules_copy):
    _rewrite(rules_copy / "scoring.yaml", 'requires_readiness: ["pure_pq_approved"]', 'requires_readiness: ["pure_pq"]')
    assert "'pure_pq' is not a declared readiness state" in _load_error(rules_copy)


# --------------------------------------------------------------------------------------
# Milestones are optional: a standard with no dates charges nothing for expiry dates
# --------------------------------------------------------------------------------------

def _leaf_scored(engine, not_after):
    import datetime

    from pqc_scan.models import CertificateData, HostFinding
    from pqc_scan.scoring import Scorer

    def certificate(name: str, **kwargs) -> CertificateData:
        return CertificateData(
            fingerprint_sha256=name, subject_cn=name, issuer="CN=CA", pub_key_algo="RSA",
            pub_key_size=3072, sig_algo="sha384WithRSAEncryption", sig_hash="sha384",
            sig_classification=engine.classify_signature("sha384WithRSAEncryption"), **kwargs,
        )

    leaf = certificate("leaf", not_after=datetime.datetime(not_after, 6, 1, tzinfo=datetime.UTC))
    finding = HostFinding(
        target=Target(hostname="leaf"), tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
        negotiated_group="x25519", pq_status="not_supported", certificate_fingerprints=["leaf", "ca"],
    )
    Scorer(engine).calculate_scores(finding, {"leaf": leaf, "ca": certificate("ca", is_ca=True)}, engine)
    return finding


def test_the_ism_charges_only_the_latest_milestone_a_certificate_outlives():
    engine = RuleEngine("asd_ism")
    assert [name for name, _ in engine.milestones] == ["transition_complete_by", "migration_started_by"]
    before, between, after = (_leaf_scored(engine, year) for year in (2027, 2029, 2032))
    assert "notAfter" not in before.authentication_explanation
    assert "notAfter > 2028 (+10)" in between.authentication_explanation
    assert "notAfter > 2030 (+20)" in after.authentication_explanation
    assert "notAfter > 2028" not in after.authentication_explanation
    assert (before.authentication_score, between.authentication_score, after.authentication_score) == (50, 60, 70)


def test_a_profile_with_no_milestones_charges_nothing_for_expiry_dates(rules_copy):
    """NCS-2 gives no dates. The engine used to fall back to 2028 and 2030 on its own."""
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    start = text.index("  milestones:\n")
    end = text.index("# ---", start)
    text = text[:start] + "\n" + text[end:]
    # A profile with no dates has nothing for the check to read, so it switches it off.
    assert text.count('"certificate.milestones": "on"') == 1
    path.write_text(text.replace('"certificate.milestones": "on"', '"certificate.milestones": "off"'), encoding="utf-8")
    scoring = rules_copy / "scoring.yaml"
    text = scoring.read_text(encoding="utf-8")
    start = text.index("  certificate_outlives:\n")
    end = text.index("\n\n", start)
    scoring.write_text(text[:start] + text[end:], encoding="utf-8")

    engine = RuleEngine("asd_ism")
    assert engine.milestones == []
    far_future = _leaf_scored(engine, 2040)
    assert "notAfter" not in far_future.authentication_explanation
    assert far_future.authentication_score == 50


@pytest.mark.parametrize(("file", "old", "new", "expected"), [
    ("scoring.yaml", '    "migration_started_by":\n      points: 10\n      label: "notAfter > 2028"\n', "",
     "no entry for milestone 'migration_started_by'"),
    ("asd_ism.yaml", '    "migration_started_by": "2028-01-01"\n', "", "the profile has no such milestone"),
    ("asd_ism.yaml", '"transition_complete_by": "2031-01-01"', '"transition_complete_by": "end of 2030"',
     "is not a date written YYYY-MM-DD"),
])
def test_a_milestone_and_its_weight_must_come_together(rules_copy, file, old, new, expected):
    _rewrite(rules_copy / file, old, new)
    assert expected in _load_error(rules_copy)


# --------------------------------------------------------------------------------------
# Report wording that belongs to the standard comes from the profile
# --------------------------------------------------------------------------------------

def _one_finding_report(engine, tmp_path):
    """HTML, SARIF and CBOM for one TLS 1.2 endpoint, written the way a scan writes them."""
    import json

    from pqc_scan.exporters import export
    from pqc_scan.models import HostFinding
    from pqc_scan.reporters import Reporter
    from pqc_scan.scoring import Scorer

    finding = HostFinding(
        target=Target(hostname="x.example"), tls_version="TLSv1.2", version="TLSv1.2",
        cipher_suite="ECDHE-RSA-AES128-GCM-SHA256", negotiated_group="secp256r1",
        pq_status="not_supported",
    )
    Scorer(engine).calculate_scores(finding, {}, engine)
    Scorer(engine).assign_readiness_band(finding)
    metadata = {"profile": engine.profile_name, "rules_version": "test"}
    reporter = Reporter([finding], {}, engine.profile_name, engine=engine, metadata=metadata)
    export(str(tmp_path / "out"), "html,sarif,cbom", [finding], {}, engine, metadata, reporter)
    return (
        (tmp_path / "out" / "report.html").read_text(encoding="utf-8"),
        json.loads((tmp_path / "out" / "findings.sarif").read_text(encoding="utf-8")),
        json.loads((tmp_path / "out" / "cbom.json").read_text(encoding="utf-8")),
        reporter,
    )


def test_the_ism_report_reads_as_it_always_did(tmp_path):
    html, sarif, cbom, reporter = _one_finding_report(RuleEngine("asd_ism"), tmp_path)
    assert "LATICE Locate phase &middot; profile <b>asd_ism</b>" in html
    assert "which cites the ASD ISM control" in html
    assert '"not recommended; however, it is not prohibited"' in html
    assert "Classifications cite the ASD Information Security Manual" in html
    assert sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"][-1] == "ASD-ISM"
    assert {"name": "pqscan:ism-controls", "value": "ISM-2082, ISM-2083"} in cbom["metadata"]["properties"]
    assert reporter._short_finding("tls_version_not_approved (ISM-1139)") == "TLS not 1.3"
    assert reporter._short_finding("symmetric_not_approved_after_2030") == "AES-128"


def test_another_standard_words_its_own_report(rules_copy, tmp_path):
    """Nothing about the ISM may be left in a report made under a profile that is not the ISM."""
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    start = text.index("text:\n  # Under the report title.")
    end = text.index("# ---", start)
    path.write_text(text[:start] + '''text:
  report_subtitle: ""
  method_source: "which cites the Example Standard <2026> section behind every entry."
  method_wording: ""
  method_notes:
    - title: "A hybrid is required."
      body: "Section 2 & 5."
  footer_citation: ""
  short_findings:
    "tls_version_not_approved": "old TLS"
  domain_verdict_meaning: "HSTS only"
  sarif_tag: "EXAMPLE-STD"
  cbom:
    classification_property: "pqscan:example-classification"
    properties: []

''' + text[end:], encoding="utf-8")

    html, sarif, cbom, reporter = _one_finding_report(RuleEngine("asd_ism"), tmp_path)
    for ism_word in ("LATICE", "ASD ISM", "Information Security Manual", "Hybrids are transitional"):
        assert ism_word not in html
    assert '<p class="sub">profile <b>asd_ism</b>' in html
    # Profile text is escaped: a standard's name cannot inject markup into the report.
    assert "the Example Standard &lt;2026&gt; section" in html
    assert "<li><b>A hybrid is required.</b> Section 2 &amp; 5.</li>" in html
    assert sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"] == [
        "cryptography", "post-quantum", "EXAMPLE-STD",
    ]
    names = {item["name"] for item in cbom["metadata"]["properties"]}
    assert "pqscan:ism-controls" not in names
    algorithm = next(c for c in cbom["components"] if c["cryptoProperties"]["assetType"] == "algorithm")
    assert algorithm["properties"][0]["name"] == "pqscan:example-classification"
    assert reporter._short_finding("tls_version_not_approved (ISM-1139)") == "old TLS"
    assert reporter._short_finding("symmetric_not_approved_after_2030") == "symmetric_not_approved_after_2030"
    assert reporter.verdict_meaning["Email/web/DNS"] == "HSTS only"


# --------------------------------------------------------------------------------------
# A profile is reached by its name in the rules folder and no other way
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", [
    "../asd_ism", "../../etc/passwd", "/etc/passwd", "asd_ism/../asd_ism", "asd_ism.yaml",
    # The last one is a well-formed name with no file behind it. Made up on purpose: a real
    # standard's name would become an installed profile one day.
    "..", " ", "ASD_ISM", "asd ism", "scoring", "common", "port_map", "selftest", "zz_not_installed",
])
def test_a_name_that_is_not_an_installed_profile_is_refused_before_any_file_is_read(name, monkeypatch):
    """`--profile ../../x` used to go straight into a file path. Now a name is looked up in
    the list of installed profiles and never joined to a folder. scoring, common and the
    others are real files in the rules folder, but they are not profiles."""
    opened = []
    real_read = profile.read_checked

    def spy(path, kind):
        opened.append(path.name)
        return real_read(path, kind)

    monkeypatch.setattr(profile, "read_checked", spy)
    with pytest.raises(profile.ProfileError, match="is not an installed profile"):
        RuleEngine(name)
    assert opened == []


def test_the_name_inside_the_file_must_be_the_file_name(rules_copy):
    """The scan cache stores profile.name and a later report reloads by it."""
    text = (rules_copy / "asd_ism.yaml").read_text(encoding="utf-8")
    (rules_copy / "copy.yaml").write_text(text, encoding="utf-8")
    assert "copy" in profile.available_profiles()
    with pytest.raises(profile.ProfileError, match="it must be 'copy', the same as the file name"):
        RuleEngine("copy")


@pytest.mark.parametrize("file_name", ["Bad-Name.yaml", "x.yaml", "9lives.yaml", "UPPER.yaml"])
def test_a_misnamed_profile_file_is_not_loaded_and_the_offline_check_says_so(rules_copy, file_name):
    from pqc_scan import checks

    installed = profile.available_profiles()
    text = (rules_copy / "asd_ism.yaml").read_text(encoding="utf-8")
    (rules_copy / file_name).write_text(text, encoding="utf-8")
    assert profile.available_profiles() == installed
    result = checks.check_profile_names()
    assert not result.ok and file_name in result.detail


def test_the_list_of_profiles_follows_the_folder(rules_copy):
    """The list is cached, so it must notice a file that appears or goes."""
    installed = profile.available_profiles()
    assert "asd_ism" in installed and "second" not in installed
    text = (rules_copy / "asd_ism.yaml").read_text(encoding="utf-8")
    (rules_copy / "second.yaml").write_text(text.replace('name: "asd_ism"', 'name: "second"'), encoding="utf-8")
    assert profile.available_profiles() == sorted([*installed, "second"])
    (rules_copy / "second.yaml").unlink()
    assert profile.available_profiles() == installed


# --------------------------------------------------------------------------------------
# A profile switches each check on or off
# --------------------------------------------------------------------------------------

def _switch(rules_copy, *checks: str, to: str = "off") -> None:
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    for check in checks:
        assert text.count(f'"{check}": "on"') == 1, check
        text = text.replace(f'"{check}": "on"', f'"{check}": "{to}"')
    path.write_text(text, encoding="utf-8")


def _weak_tls12(engine):
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    finding = HostFinding(
        target=Target(hostname="x.example"), tls_version="TLSv1.2",
        cipher_suite="TLS_RSA_WITH_AES_128_CBC_SHA", negotiated_group="secp256r1",
        pq_status="not_supported", groups_supported=["secp256r1", "X25519MLKEM768"],
        best_supported_group="X25519MLKEM768",
        accepted_cipher_suites=["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
    )
    Scorer(engine).calculate_scores(finding, {}, engine)
    return finding


def test_the_ism_runs_every_check_the_engine_has():
    """So the ISM report lists nothing as not assessed. The one check the ISM has no rule
    for is marked as no part of the standard, which no report shows."""
    engine = RuleEngine("asd_ism")
    assert engine.checks_off() == []
    assert engine.checks_not_in_standard() == [
        "tls.cipher_suites", "tls.signature_scheme", "tls.encrypt_then_mac",
        "tls.dh_safe_prime", "certificate.validity", "certificate.hash_strength",
        "certificate.issuer_strength", "certificate.rfc5280", "certificate.revocation_address", "certificate.ocsp_stapling",
        "ipsec.signature_hashes", "domain.ech",
    ]
    assert not engine.check_on("tls.cipher_suites")
    # This host is built without a certificate, so it also carries the "not observed" line,
    # which is no check's finding.
    keys = {
        engine.without_reference(item).split(":")[0]
        for item in _weak_tls12(engine).rule_findings if "(not observed" not in item
    }
    assert keys == {
        "tls_version_not_approved", "cipher_not_aes_gcm", "symmetric_not_approved_after_2030",
        "no_forward_secrecy", "unapproved_cipher_accepted", "static_rsa_key_transport_accepted",
        "capability_exceeds_default_negotiation",
    }


@pytest.mark.parametrize(("check", "gone"), [
    ("tls.version", {"tls_version_not_approved"}),
    ("tls.cipher_family", {"cipher_not_aes_gcm"}),
    ("tls.symmetric", {"symmetric_not_approved_after_2030"}),
    ("tls.forward_secrecy", {"no_forward_secrecy", "static_rsa_key_transport_accepted"}),
    ("tls.accepted_suites", {"unapproved_cipher_accepted"}),
    ("tls.capability", {"capability_exceeds_default_negotiation"}),
])
def test_a_check_that_is_off_raises_no_finding_and_costs_nothing(rules_copy, check, gone):
    """A check the standard does not have is not a finding under that profile."""
    already_off = RuleEngine("asd_ism").checks_off()
    before = _weak_tls12(RuleEngine("asd_ism"))
    _switch(rules_copy, check)
    engine = RuleEngine("asd_ism")
    after = _weak_tls12(engine)

    def keys(finding):
        return {engine.without_reference(item).split(":")[0] for item in finding.rule_findings}

    assert keys(before) - keys(after) == gone
    assert [item for item in engine.checks_off() if item not in already_off] == [check]
    for key in gone:
        assert key not in after.confidentiality_explanation


def test_a_check_left_out_of_the_profile_is_off(rules_copy):
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    line = '  "tls.capability": "on"              # supports a stronger group than it negotiates\n'
    assert text.count(line) == 1
    already_off = RuleEngine("asd_ism").checks_off()
    path.write_text(text.replace(line, ""), encoding="utf-8")
    assert [item for item in RuleEngine("asd_ism").checks_off() if item not in already_off] == ["tls.capability"]


@pytest.mark.parametrize(("old", "new", "expected"), [
    ('"tls.version": "on" ', '"tls.versions": "on" ', "checks.tls.versions: the engine has no such check"),
    ('"tls.version": "on" ', '"tls.version": "yes" ', 'checks.tls.version: must be "on", "off" or "not_in_standard"'),
    ('"tls.version": "on" ', "\"tls.version\": on ", "checks.tls.version: expected a string, found a true or false"),
    ('  approved_versions: ["TLSv1.3"]                      # ISM-1139\n', "",
     "checks.tls.version is on but the profile has no tls.approved_versions"),
    ('  required_cipher_family: "AES-GCM"', '  required_cipher_family: "AES-OCB"',
     "'AES-OCB' is not a cipher family common.yaml defines for tls"),
])
def test_a_check_that_is_on_must_exist_and_have_what_it_reads(rules_copy, old, new, expected):
    """A misspelt check would never run. One switched on without its parameters would judge
    every host by an empty rule."""
    _rewrite(rules_copy / "asd_ism.yaml", old, new)
    assert expected in _load_error(rules_copy)


def test_a_check_that_is_on_must_have_its_weight(rules_copy):
    _rewrite(rules_copy / "scoring.yaml", '    "tls_version_not_approved": 10\n', "")
    assert "checks.tls.version is on but the scoring file has no confidentiality.protocol.tls_version_not_approved" in _load_error(rules_copy)


def test_asking_about_a_check_the_engine_does_not_have_is_a_bug_not_an_off():
    with pytest.raises(KeyError):
        RuleEngine("asd_ism").check_on("tls.verison")


def test_domain_checks_that_are_off_are_not_looked_up_or_reported(rules_copy, monkeypatch):
    """A standard with no email controls sends no mail-related DNS queries, and a domain row
    reports only what the profile asks about."""
    import asyncio

    from pqc_scan import probes
    from pqc_scan.domain_probe import DomainObservation

    _switch(rules_copy, "domain.spf", "domain.dmarc", "domain.dkim", "domain.mta_sts", "domain.dnssec")
    engine = RuleEngine("asd_ism")
    asked = []

    async def observe(domain, timeout, wanted=None, server=None, resolver_checks=None):
        asked.append(wanted)
        return DomainObservation(domain=domain, observed={"hsts"})

    monkeypatch.setattr(probes, "probe_domain", observe)
    target = Target(hostname="example.test", port=0, protocol="domain")
    finding = asyncio.run(probes.probe_domain_target(target, probes.ProbeContext(engine=engine)))
    assert asked == [{"hsts"}]
    assert finding.rule_findings == ["hsts_absent (ISM-1424)"]


def test_the_domain_probe_sends_only_the_lookups_that_are_wanted(monkeypatch):
    import asyncio

    from pqc_scan import domain_probe

    looked_up = []

    async def resolve(name, timeout=5.0, server=None):
        looked_up.append(name)
        return []

    async def no_site(domain, timeout):
        return None, None, False

    monkeypatch.setattr(domain_probe, "resolve_txt", resolve)
    monkeypatch.setattr(domain_probe, "_fetch_hsts", no_site)
    observation = asyncio.run(domain_probe.probe_domain("example.test", 1.0, {"hsts"}))
    assert looked_up == []
    # Nothing was observed, so the domain is not measured. It must not read as a clean one.
    assert observation.not_testable_reason == "site_unreachable"

    looked_up.clear()
    asyncio.run(domain_probe.probe_domain("example.test", 1.0, {"spf"}))
    assert looked_up == ["example.test"]


def test_the_report_lists_checks_that_did_not_run(rules_copy, tmp_path):
    """A requirement nobody looked at must never be read as one that was met."""
    engine = RuleEngine("asd_ism")
    html, _, _, _ = _one_finding_report(engine, tmp_path / "all")
    off = engine.checks_off()
    if off:
        assert f"<b>Not assessed under this profile:</b> {', '.join(off)}." in html
    else:
        assert "Not assessed under this profile" not in html

    _switch(rules_copy, "domain.spf", "tls.capability")
    engine = RuleEngine("asd_ism")
    html, _, _, _ = _one_finding_report(engine, tmp_path / "some")
    assert {"tls.capability", "domain.spf"} <= set(engine.checks_off())
    assert f"<b>Not assessed under this profile:</b> {', '.join(engine.checks_off())}." in html


# --------------------------------------------------------------------------------------
# Key sizes at SECRET and TOP SECRET (ISM-1765, ISM-1759)
# --------------------------------------------------------------------------------------

def _scored_leaf(level: str, algorithm: str, bits: int):
    """A TLS 1.3 endpoint with one certificate, scored at a level."""
    from pqc_scan.models import CertificateData, HostFinding, Target
    from pqc_scan.scoring import Scorer

    engine = RuleEngine("asd_ism")
    certificate = CertificateData(
        subject_cn="leaf.example", issuer="CN=ca.example", sans=["leaf.example"],
        not_before=datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
        not_after=datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC),
        pub_key_algo=algorithm, pub_key_size=bits, pub_key_curve=None,
        sig_algo="sha384WithRSAEncryption", sig_hash="sha384", is_self_signed=False,
        fingerprint_sha256="ab" * 32,
        pub_key_classification=engine.classify_public_key(algorithm),
        sig_classification=engine.classify_signature("sha384WithRSAEncryption"),
    )
    finding = HostFinding(
        target=Target(hostname="leaf.example", classification=level), service="tls",
        tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
        pq_status="not_supported", certificate_fingerprints=[certificate.fingerprint_sha256],
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {certificate.fingerprint_sha256: certificate}, engine)
    scorer.assign_readiness_band(finding)
    return finding


@pytest.mark.parametrize("level", ["S", "TS"])
def test_an_rsa_2048_certificate_is_below_the_minimum_at_secret_and_top_secret(level):
    """ISM-1765: at least 3072 bits. The base minimum of 2048 (ISM-0476) was applied at every
    level, so a 2048-bit certificate on a SECRET system passed the key size check."""
    finding = _scored_leaf(level, "RSA", 2048)
    assert "key_size_below_minimum (ISM-1759, ISM-1765)" in finding.rule_findings
    assert finding.readiness_band == 1


@pytest.mark.parametrize("level", ["NC", "OS", "P"])
def test_an_rsa_2048_certificate_still_meets_the_minimum_below_secret(level):
    finding = _scored_leaf(level, "RSA", 2048)
    assert not any(item.startswith("key_size_below_minimum") for item in finding.rule_findings)
    assert "key_size_below_preferred (informational)" in finding.rule_findings
    assert finding.readiness_band == 2


@pytest.mark.parametrize("level", ["S", "TS"])
def test_an_rsa_3072_certificate_meets_the_minimum_at_secret_and_top_secret(level):
    finding = _scored_leaf(level, "RSA", 3072)
    assert not any(item.startswith("key_size_below") for item in finding.rule_findings)


def test_below_the_base_minimum_the_reference_is_the_base_control():
    finding = _scored_leaf("OS", "RSA", 1024)
    assert "key_size_below_minimum (ISM-0472/0474/0475/0476)" in finding.rule_findings


@pytest.mark.parametrize(("level", "group", "classification"), [
    ("OS", "ffdhe2048", "NOT_APPROVED_AFTER_2030"),
    ("S", "ffdhe2048", "NOT_APPROVED"),
    ("TS", "ffdhe2048", "NOT_APPROVED"),
    ("S", "ffdhe3072", "NOT_APPROVED_AFTER_2030"),
    ("TS", "ffdhe4096", "NOT_APPROVED_AFTER_2030"),
    ("OS", "dhe-2048", "NOT_APPROVED_AFTER_2030"),
    ("S", "dhe-2048", "NOT_APPROVED"),
    ("TS", "dhe-3071", "NOT_APPROVED"),
    ("TS", "dhe-3072", "NOT_APPROVED_AFTER_2030"),
    ("TS", "secp384r1", "NOT_APPROVED_AFTER_2030"),
    ("TS", "MLKEM1024", "APPROVED"),
])
def test_a_dh_modulus_is_held_to_the_minimum_of_its_level(level, group, classification):
    """ISM-1759: at least 3072 bits at SECRET and TOP SECRET, for a named group and for a
    prime the server made itself. Groups that are not finite-field DH are untouched."""
    assert RuleEngine("asd_ism").at(level).classify_key_exchange(group) == classification


def test_a_level_keeps_the_key_sizes_and_references_it_does_not_replace():
    engine = RuleEngine("asd_ism")
    base, secret = engine.rules, engine.at("S").rules
    assert secret["key_sizes"]["ECDSA"] == base["key_sizes"]["ECDSA"]
    assert secret["key_sizes"]["ECDH"] == base["key_sizes"]["ECDH"]
    assert secret["key_sizes"]["RSA"] == {"minimum_bits": 3072, "preferred_bits": 3072}
    changed = {key for key in base["controls"] if base["controls"][key] != secret["controls"][key]}
    assert changed == {
        "key_size_below_minimum", "key_exchange_not_approved", "unapproved_group_accepted", "ipsec_dh_group",
        "signature_not_approved",
        # An accepted DHE suite barred for its modulus: ISM-0472, and ISM-1759 at S and TS.
        "unapproved_cipher_accepted.dhe_modulus",
    }
    assert "certificate_key_not_accepted" in base["controls"]
    # One reference exists at S and TS only: what an SSH group exchange could not show.
    assert set(secret["controls"]) - set(base["controls"]) == {"ssh_key_exchange_strength"}
    assert set(base["controls"]) <= set(secret["controls"])


def test_a_level_cannot_give_a_reference_that_is_not_text(rules_copy):
    _rewrite(
        rules_copy / "asd_ism.yaml",
        '      "key_size_below_minimum": "ISM-1759, ISM-1765"\n      "key_exchange_not_approved": "ISM-0471, ISM-1759, ISM-1761"',
        '      "key_size_below_minimum": 1765\n      "key_exchange_not_approved": "ISM-0471, ISM-1759, ISM-1761"',
    )
    with pytest.raises(profile.ProfileError, match="key_size_below_minimum"):
        RuleEngine("asd_ism")


# --------------------------------------------------------------------------------------
# One name per curve
# --------------------------------------------------------------------------------------

def _scored_curve(level: str, curve: str, bits: int):
    """A TLS 1.3 endpoint whose leaf certificate has an ECDSA key on this curve."""
    from pqc_scan.models import CertificateData, HostFinding, Target
    from pqc_scan.scoring import Scorer

    engine = RuleEngine("asd_ism")
    certificate = CertificateData(
        subject_cn="leaf.example", issuer="CN=ca.example", sans=["leaf.example"],
        not_before=datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
        not_after=datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC),
        pub_key_algo="ECDSA", pub_key_size=bits, pub_key_curve=curve,
        sig_algo="ecdsa-with-SHA384", sig_hash="sha384", is_self_signed=False,
        fingerprint_sha256="cd" * 32,
        pub_key_classification=engine.classify_public_key("ECDSA"),
        sig_classification=engine.classify_signature("ecdsa-with-SHA384"),
    )
    finding = HostFinding(
        target=Target(hostname="leaf.example", classification=level), service="tls",
        tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
        pq_status="not_supported", certificate_fingerprints=[certificate.fingerprint_sha256],
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {certificate.fingerprint_sha256: certificate}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def _violates(finding) -> bool:
    return any(item.startswith("classification_curve_violation") for item in finding.rule_findings)


@pytest.mark.parametrize("level", ["S", "TS"])
@pytest.mark.parametrize("spelling", ["secp521r1", "p-521", "P-521"])
def test_a_p521_certificate_is_allowed_at_secret_and_top_secret(level, spelling):
    """ISM-1763 and ISM-1764 allow P-521. The certificate parser called the curve secp521r1
    and the allowed list says p-521, so a P-521 certificate was flagged as a curve violation
    and put in band 1."""
    finding = _scored_curve(level, spelling, 521)
    assert not _violates(finding)
    assert finding.readiness_band == 2


def test_a_curve_that_is_not_allowed_is_still_a_violation():
    assert _violates(_scored_curve("TS", "secp256r1", 256))
    assert _violates(_scored_curve("TS", "prime256v1", 256))
    assert not _violates(_scored_curve("S", "prime256v1", 256))
    assert _violates(_scored_curve("S", "secp256k1", 256))        # no alias: judged under its own name


def test_the_preferred_curve_is_matched_under_any_of_its_names():
    assert "curve_below_preferred (informational)" not in _scored_curve("OS", "P-384", 384).rule_findings
    assert "curve_below_preferred (informational)" in _scored_curve("OS", "p-521", 521).rule_findings


def test_a_profile_may_write_the_allowed_curve_under_either_name(rules_copy):
    _rewrite(
        rules_copy / "asd_ism.yaml",
        '        allowed_curves: ["secp384r1", "p-521"]',
        '        allowed_curves: ["P-384", "secp521r1"]',
    )
    assert not _violates(_scored_curve("TS", "secp521r1", 521))
    assert not _violates(_scored_curve("TS", "secp384r1", 384))
    assert _violates(_scored_curve("TS", "secp256r1", 256))


def test_a_certificates_curve_gets_the_name_the_rules_use():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from pqc_scan.parsers import parse_certificate_pem

    def curve_of(curve) -> str | None:
        key = ec.generate_private_key(curve)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "curve.example")])
        now = datetime.datetime.now(datetime.UTC)
        certificate = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA384())
        )
        pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
        return parse_certificate_pem(pem, RuleEngine("asd_ism")).pub_key_curve

    assert curve_of(ec.SECP521R1()) == "p-521"
    assert curve_of(ec.SECP384R1()) == "secp384r1"
    assert curve_of(ec.SECP256R1()) == "secp256r1"
    assert curve_of(ec.SECP256K1()) == "secp256k1"


def test_one_name_for_a_group_or_curve():
    assert profile.canonical_group("secp521r1") == profile.canonical_group("P-521") == "p-521"
    assert profile.canonical_group("prime256v1") == "secp256r1"
    assert profile.canonical_group("brainpoolP384r1") == "brainpoolP384r1"
    assert profile.canonical_group(None) is None and profile.canonical_group("") == ""


def test_a_none_integrity_family_that_common_yaml_does_not_define_stops_the_load(rules_copy):
    """An unknown family has no words to look for, so every transform would count as in it
    and the ISM-0998 rule would never fire. A misspelling must not pass quietly."""
    _rewrite(
        rules_copy / "asd_ism.yaml",
        'integrity_none_only_with: "AES-GCM"', 'integrity_none_only_with: "AES-GMC"',
    )
    with pytest.raises(profile.ProfileError, match="integrity_none_only_with"):
        RuleEngine("asd_ism")


# --------------------------------------------------------------------------------------
# "Stronger crypto always scores better" compares like with like
# --------------------------------------------------------------------------------------

def test_the_tls_1_2_rung_is_compared_with_the_same_group_on_tls_1_3(rules_copy):
    """The classical group on TLS 1.2 was compared with whatever rung came last on the
    ladder, a different group. Under the ISM both sat at the cap. Here the weights are
    changed so they do not: a rejected group on TLS 1.3 scores 100 and an accepted
    classical group on TLS 1.2 scores less, which is correct and used to fail the check."""
    from pqc_scan import checks

    _rewrite(
        rules_copy / "scoring.yaml",
        '"NOT_APPROVED_AFTER_2030": 80        # classical ECDH/DH, retires end of 2030',
        '"NOT_APPROVED_AFTER_2030": 20',
    )
    rejected = checks._scored("asd_ism", negotiated_group="MLKEM512", tls_version="TLSv1.3",
                              cipher_suite="TLS_AES_256_GCM_SHA384", pq_status="supported")
    classical_on_1_2 = checks._scored("asd_ism", negotiated_group="x25519", tls_version="TLSv1.2",
                                      cipher_suite="TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", pq_status="not_supported")
    # The situation the old comparison tripped over.
    assert rejected.confidentiality_score > classical_on_1_2.confidentiality_score

    result = checks.check_weaker_crypto_never_scores_better("asd_ism")
    assert result.ok, result.detail


def test_the_same_group_scoring_better_on_tls_1_2_is_still_caught(rules_copy):
    """What the comparison is for. With the TLS 1.2 penalty turned into a bonus, the same
    group scores better one protocol version down, and the check must say so."""
    from pqc_scan import checks

    path = rules_copy / "scoring.yaml"
    _rewrite(path, '"NOT_APPROVED_AFTER_2030": 80        # classical ECDH/DH, retires end of 2030', '"NOT_APPROVED_AFTER_2030": 40')
    _rewrite(path, '    "tls_version_not_approved": 10\n', '    "tls_version_not_approved": -50\n')

    result = checks.check_weaker_crypto_never_scores_better("asd_ism")
    assert not result.ok
    assert "x25519 on TLSv1.3 scored" in result.detail and "worse than x25519 on TLSv1.2" in result.detail


def test_a_ladder_out_of_order_is_still_caught(rules_copy):
    from pqc_scan import checks

    _rewrite(rules_copy / "scoring.yaml", '"APPROVED": 0                        # pure ML-KEM-1024', '"APPROVED": 60')
    result = checks.check_weaker_crypto_never_scores_better("asd_ism")
    assert not result.ok
    assert "MLKEM1024 on TLSv1.3 scored 60, worse than MLKEM768 on TLSv1.3 at 25" in result.detail


def test_the_ism_profile_passes_the_check_as_shipped():
    from pqc_scan import checks

    result = checks.check_weaker_crypto_never_scores_better("asd_ism")
    assert result.ok, result.detail


# --------------------------------------------------------------------------------------
# A readiness state may raise a finding and keep its band
# --------------------------------------------------------------------------------------

STATE_LINE = '    note: "approved now, not beyond 2030"\n'


def _state_finding(rules_copy, lines: str) -> None:
    """Give the ISM's hybrid state these lines, in place of any finding it has of its own,
    and take out any note weights. The tests below are about the mechanism, so they must not
    depend on whether the ISM uses it."""
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count(STATE_LINE) == 1
    head, tail = text.split(STATE_LINE)
    following = tail[tail.index("  - name:"):]
    path.write_text(head + STATE_LINE + lines + following, encoding="utf-8")
    _note_weights(rules_copy, "")


def _note_weights(rules_copy, lines: str) -> None:
    """The same for the scoring file: these lines are the only note weights it has."""
    import re

    path = rules_copy / "scoring.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("\nauthentication:\n") == 1
    head, tail = text.split("\nauthentication:\n")
    head = re.sub(r"(?m)^  informational:\n(?:    .*\n)+", "", head)
    head = re.sub(r"(?m)^  informational_note_cap: \d+\n", "", head)
    anchor = "  no_pq_group_offered: 20\n"
    assert head.count(anchor) == 1
    path.write_text(head.replace(anchor, anchor + lines) + "\nauthentication:\n" + tail, encoding="utf-8")


def _tls(engine, group: str, level: str | None = None):
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    finding = HostFinding(
        target=Target(hostname="x.example", classification=level), service="tls", tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group=group, pq_status="supported",
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def test_a_state_with_a_finding_lists_it_and_keeps_score_and_band(rules_copy):
    _state_finding(rules_copy, "")
    before = _tls(RuleEngine("asd_ism"), "X25519MLKEM768")
    _state_finding(rules_copy, '    finding: "made_up_state_finding"\n')
    after = _tls(RuleEngine("asd_ism"), "X25519MLKEM768")

    assert "made_up_state_finding" in after.rule_findings
    assert [item for item in after.rule_findings if item != "made_up_state_finding"] == before.rule_findings
    assert (after.confidentiality_score, after.readiness_band) == (before.confidentiality_score, before.readiness_band)
    assert after.readiness_band == 4
    # Another state raises nothing.
    assert "made_up_state_finding" not in _tls(RuleEngine("asd_ism"), "MLKEM1024").rule_findings


def test_the_finding_carries_the_profiles_reference(rules_copy):
    path = rules_copy / "asd_ism.yaml"
    _state_finding(rules_copy, '    finding: "made_up_state_finding"\n')
    _rewrite(path, '  "tls_version_not_approved": "ISM-1139"\n',
             '  "tls_version_not_approved": "ISM-1139"\n  "made_up_state_finding": "ISM-1995"\n')
    assert "made_up_state_finding (ISM-1995)" in _tls(RuleEngine("asd_ism"), "X25519MLKEM768").rule_findings


def test_a_finding_listed_as_informational_is_a_note_with_a_token_weight(rules_copy):
    _state_finding(rules_copy, "")
    before = _tls(RuleEngine("asd_ism"), "X25519MLKEM768")
    _state_finding(rules_copy, '    finding: "made_up_state_finding"\n')
    _note_weights(rules_copy, '  informational:\n    "made_up_state_finding": 7\n  informational_note_cap: 3\n')
    after = _tls(RuleEngine("asd_ism"), "X25519MLKEM768")

    assert "made_up_state_finding (informational)" in after.rule_findings
    # The weight, held to the cap for notes.
    assert after.confidentiality_score == before.confidentiality_score + 3
    assert "made_up_state_finding (informational) (+3)" in after.confidentiality_explanation
    assert after.readiness_band == before.readiness_band == 4


def test_a_finding_limited_to_some_algorithms_is_raised_for_those_alone(rules_copy):
    _state_finding(
        rules_copy, '    finding: "made_up_state_finding"\n    finding_only_for: ["X25519MLKEM768", "mlkem768x25519-sha256"]\n',
    )
    engine = RuleEngine("asd_ism")
    assert "made_up_state_finding" in _tls(engine, "X25519MLKEM768").rule_findings
    assert "made_up_state_finding" in _tls(engine, "x25519mlkem768").rule_findings          # any letter case
    # The same state and the same band, and the finding does not apply to this group.
    other = _tls(engine, "SecP384r1MLKEM1024")
    assert other.pq_readiness == "hybrid_transitional" and other.readiness_band == 4
    assert "made_up_state_finding" not in other.rule_findings
    # SSH: every method of the best class has to be on the list.
    assert engine.readiness_finding("hybrid_transitional", ["mlkem768x25519-sha256"]) == "made_up_state_finding"
    assert engine.readiness_finding("hybrid_transitional", ["mlkem768x25519-sha256", "mlkem1024nistp384-sha384"]) is None
    assert engine.readiness_finding("hybrid_transitional", []) is None
    assert engine.readiness_finding("classical_only", ["X25519MLKEM768"]) is None


def _probed(monkeypatch, engine, protocol: str, observation, level: str | None = None):
    """One SSH or IKE endpoint, from a canned observation through the probe, the scorer and
    the band."""
    from pqc_scan import probes
    from pqc_scan.scoring import Scorer

    async def fake(*args, **kwargs):
        return observation

    monkeypatch.setattr(probes, "probe_ssh" if protocol == "ssh" else "probe_ike", fake)
    target = Target(hostname="x.example", port=22 if protocol == "ssh" else 500, protocol=protocol, classification=level)
    finding = asyncio.run(probes.probe_for(protocol)(target, probes.ProbeContext(engine=engine)))
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def _ssh_offering(*methods: str):
    from pqc_scan.ssh_probe import SSHObservation

    return SSHObservation(
        banner="SSH-2.0-test", protocol_version="2.0", software="test", kex_algorithms=list(methods),
        host_key_algorithms=["rsa-sha2-512"], ciphers=["aes256-gcm@openssh.com"], macs=["hmac-sha2-512-etm@openssh.com"],
    )


def _ike_choosing(group: str):
    from pqc_scan.ike_probe import IKEObservation

    return IKEObservation(
        responded=True, version_major=2, encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
        prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group=group,
    )


def test_ssh_and_ike_raise_the_states_finding_too(rules_copy, monkeypatch):
    _state_finding(
        rules_copy,
        '    finding: "made_up_state_finding"\n    finding_only_for: ["mlkem768x25519-sha256", "ML_KEM_768"]\n',
    )
    engine = RuleEngine("asd_ism")

    ssh = _probed(monkeypatch, engine, "ssh", _ssh_offering("mlkem768x25519-sha256", "curve25519-sha256"))
    assert ssh.pq_readiness == "hybrid_transitional" and ssh.readiness_band == 4
    assert "made_up_state_finding" in ssh.rule_findings
    # A better method of the same class on offer: the finding no longer applies.
    both = _probed(monkeypatch, engine, "ssh", _ssh_offering("mlkem768x25519-sha256", "mlkem1024nistp384-sha384"))
    assert both.pq_readiness == "hybrid_transitional"
    assert "made_up_state_finding" not in both.rule_findings

    ike = _probed(monkeypatch, engine, "ipsec", _ike_choosing("ML_KEM_768"))
    assert ike.pq_readiness == "hybrid_transitional" and ike.readiness_band == 4
    assert "made_up_state_finding" in ike.rule_findings
    assert "made_up_state_finding" not in _probed(monkeypatch, engine, "ipsec", _ike_choosing("ML_KEM_1024")).rule_findings
    assert "made_up_state_finding" not in _probed(monkeypatch, engine, "ipsec", _ike_choosing("ECP_384")).rule_findings


def test_a_weight_for_a_finding_no_state_raises_stops_the_load(rules_copy):
    _state_finding(rules_copy, "")
    _note_weights(rules_copy, '  informational:\n    "nobody_raises_this": 5\n')
    with pytest.raises(profile.ProfileError, match="nobody_raises_this"):
        RuleEngine("asd_ism")


def test_finding_only_for_needs_a_finding(rules_copy):
    _state_finding(rules_copy, '    finding_only_for: ["X25519MLKEM768"]\n')
    with pytest.raises(profile.ProfileError, match="finding_only_for"):
        RuleEngine("asd_ism")


# --------------------------------------------------------------------------------------
# An IKE table may name the key length of an encryption transform
# --------------------------------------------------------------------------------------

def test_a_transform_with_its_key_length_is_looked_up_before_the_bare_name(rules_copy):
    path = rules_copy / "asd_ism.yaml"
    _rewrite(path, '    "APPROVED": ["ENCR_AES_GCM_16"]\n', '    "APPROVED": ["ENCR_AES_GCM_16_256"]\n')
    _rewrite(path, '"TRANSITIONAL": ["ENCR_AES_GCM_12", "ENCR_AES_GCM_8", "ENCR_AES_CCM_16"]',
             '"TRANSITIONAL": ["ENCR_AES_GCM_12", "ENCR_AES_GCM_8", "ENCR_AES_CCM_16", "ENCR_AES_GCM_16"]')
    engine = RuleEngine("asd_ism")
    assert engine.classify_ipsec("encryption", "ENCR_AES_GCM_16", 256) == "APPROVED"
    assert engine.classify_ipsec("encryption", "encr_aes_gcm_16", 256) == "APPROVED"
    # A length the table does not name falls back to the bare transform.
    assert engine.classify_ipsec("encryption", "ENCR_AES_GCM_16", 128) == "TRANSITIONAL"
    assert engine.classify_ipsec("encryption", "ENCR_AES_GCM_16") == "TRANSITIONAL"
    assert engine.classify_ipsec("encryption", "ENCR_MADE_UP", 128) == engine.unknown_class


def test_verify_and_the_scanner_agree_on_a_state_note(rules_copy):
    # pqc verify re-scores from OpenSSL's facts with its own arithmetic. A note with a weight
    # that only the scanner charged would show every such host as a DIFF.
    from pqc_scan.verify import independent_scores

    _state_finding(rules_copy, '    finding: "made_up_state_finding"\n    finding_only_for: ["X25519MLKEM768"]\n')
    _note_weights(rules_copy, '  informational:\n    "made_up_state_finding": 7\n  informational_note_cap: 3\n')
    engine = RuleEngine("asd_ism")
    target = {"criticality": "medium", "data_lifetime_years": 0}
    for group in ("X25519MLKEM768", "x25519mlkem768", "SecP384r1MLKEM1024", "MLKEM1024", "x25519"):
        facts = {
            "group": group, "pq_groups": [] if group == "x25519" else [group], "tls_version": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384", "leaf_signature": "sha256WithRSAEncryption",
            "leaf_hash": "sha256", "leaf_key": "rsaEncryption 2048", "intermediate_signatures": [],
            "validation_failures": [], "leaf_not_after": "Jan 1 2027 00:00:00 GMT",
        }
        scanner = _tls(engine, group)
        if group == "x25519":
            scanner = _tls_classical(engine, group)
        assert independent_scores(facts, target, "asd_ism")[0] == scanner.confidentiality_score, group
    assert independent_scores({**facts, "group": "X25519MLKEM768", "pq_groups": ["X25519MLKEM768"]}, target, "asd_ism")[0] == 23


def _tls_classical(engine, group: str):
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    finding = HostFinding(
        target=Target(hostname="x.example"), service="tls", tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group=group, pq_status="not_supported",
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    return finding


# --------------------------------------------------------------------------------------
# Key exchange tables by level, from the probe to the band (TLS, SSH, IKE)
# --------------------------------------------------------------------------------------

LEVEL_KEY_EXCHANGE = """levels:
  "NC":
    key_exchange_groups:
      "APPROVED": ["MLKEM1024"]
      "TRANSITIONAL": ["SecP384r1MLKEM1024"]
      "NOT_APPROVED_AFTER_2030": ["secp384r1"]
      "REVIEW": []
      "NOT_APPROVED": ["X25519MLKEM768", "x25519", "rsa_kx"]
    ssh:
      key_exchange:
        "APPROVED": []
        "TRANSITIONAL": ["mlkem1024nistp384-sha384"]
        "NOT_APPROVED_AFTER_2030": ["ecdh-sha2-nistp384"]
        "REVIEW": []
        "NOT_APPROVED": ["mlkem768x25519-sha256", "curve25519-sha256"]
    ipsec:
      dh_groups:
        "APPROVED": ["ML_KEM_1024"]
        "TRANSITIONAL": ["ECP_384"]
        "NOT_APPROVED_AFTER_2030": []
        "REVIEW": []
        "NOT_APPROVED": ["ML_KEM_768", "MODP_2048"]
"""


@pytest.fixture
def key_exchange_by_level(rules_copy):
    """The ISM with made-up key exchange tables at NC, a level it does not otherwise change."""
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("\nlevels:\n") == 1 and '\n  "NC":' not in text
    path.write_text(text.replace("\nlevels:\n", "\n" + LEVEL_KEY_EXCHANGE), encoding="utf-8")
    return RuleEngine("asd_ism")


def test_a_tls_group_is_judged_by_the_table_of_the_targets_level(key_exchange_by_level):
    engine = key_exchange_by_level
    base = _tls(engine, "X25519MLKEM768")
    assert (base.pq_readiness, base.readiness_band) == ("hybrid_transitional", 4)
    assert not any(item.startswith("key_exchange_not_approved") for item in base.rule_findings)

    level = _tls(engine, "X25519MLKEM768", "NC")
    assert level.target.classification == "NC"
    assert (level.pq_readiness, level.readiness_band) == ("classical_only", 1)
    assert any(item.startswith("key_exchange_not_approved") for item in level.rule_findings)
    assert level.confidentiality_score > base.confidentiality_score
    # A group the level keeps is unchanged by it.
    kept = _tls(engine, "SecP384r1MLKEM1024", "NC")
    assert (kept.pq_readiness, kept.readiness_band) == ("hybrid_transitional", 4)


def test_the_capability_probe_tries_the_groups_of_the_targets_level(key_exchange_by_level):
    engine = key_exchange_by_level
    base, at_level = engine.probe_groups(), engine.for_target(Target(hostname="x.example", classification="NC")).probe_groups()
    assert {name.lower() for name in at_level} == {"mlkem1024", "secp384r1mlkem1024", "secp384r1", "x25519mlkem768", "x25519"}
    # A group the level's table does not place is not offered for that target.
    assert "secp256r1mlkem768" in {name.lower() for name in base}
    assert "secp256r1mlkem768" not in {name.lower() for name in at_level}


def test_ssh_methods_are_judged_by_the_table_of_the_targets_level(key_exchange_by_level, monkeypatch):
    engine = key_exchange_by_level
    offer = _ssh_offering("mlkem768x25519-sha256", "ecdh-sha2-nistp384")

    base = _probed(monkeypatch, engine, "ssh", offer)
    assert (base.pq_readiness, base.readiness_band) == ("hybrid_transitional", 4)

    level = _probed(monkeypatch, engine, "ssh", offer, "NC")
    assert level.pq_readiness == "classical_only" and level.readiness_band == 1
    assert level.negotiated_group == "ecdh-sha2-nistp384"
    classes = {item["name"]: item["classification"] for item in level.algorithms["key_exchange"]}
    assert classes == {"mlkem768x25519-sha256": "NOT_APPROVED", "ecdh-sha2-nistp384": "NOT_APPROVED_AFTER_2030"}
    assert any("unapproved_algorithm_offered" in item and "mlkem768x25519-sha256" in item for item in level.rule_findings)


def test_an_ike_group_is_judged_by_the_table_of_the_targets_level(key_exchange_by_level, monkeypatch):
    engine = key_exchange_by_level
    base = _probed(monkeypatch, engine, "ipsec", _ike_choosing("ML_KEM_768"))
    assert (base.pq_readiness, base.readiness_band) == ("hybrid_transitional", 4)

    # The ISM names the readiness of IKE groups by name. A group the level rejects is not
    # post-quantum ready, whatever that map says.
    level = _probed(monkeypatch, engine, "ipsec", _ike_choosing("ML_KEM_768"), "NC")
    assert level.algorithms["key_exchange"][0]["classification"] == "NOT_APPROVED"
    assert level.pq_readiness == "classical_only" and level.pq_status == "not_supported"
    assert level.readiness_band is not None and level.readiness_band <= 1
    assert level.confidentiality_score == 100

    kept = _probed(monkeypatch, engine, "ipsec", _ike_choosing("ML_KEM_1024"), "NC")
    assert (kept.pq_readiness, kept.readiness_band) == ("pure_pq_approved", 5)


# --------------------------------------------------------------------------------------
# An SSH method whose strength the scan cannot measure
# --------------------------------------------------------------------------------------

NOT_MEASURED = """levels:
  "NC":
    ssh:
      not_measured:
        "diffie-hellman-group-exchange-sha256": "made-up reason"
        "diffie-hellman-group1-sha1": "made-up reason"
    controls:
      "ssh_key_exchange_strength": "ISM-1759"
"""


@pytest.fixture
def ssh_not_measured(rules_copy):
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("\nlevels:\n") == 1 and '\n  "NC":' not in text
    path.write_text(text.replace("\nlevels:\n", "\n" + NOT_MEASURED), encoding="utf-8")
    return RuleEngine("asd_ism")


def test_an_ssh_method_the_scan_cannot_measure_is_reported_as_not_observed(ssh_not_measured, monkeypatch):
    engine = ssh_not_measured
    offer = _ssh_offering("ecdh-sha2-nistp384", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group1-sha1")
    label = "ssh_key_exchange_strength (ISM-1759) (not observed: diffie-hellman-group-exchange-sha256, made-up reason)"

    base = _probed(monkeypatch, engine, "ssh", offer)
    assert not any("ssh_key_exchange_strength" in item for item in base.rule_findings)

    level = _probed(monkeypatch, engine, "ssh", offer, "NC")
    assert label in level.rule_findings
    # The method keeps its classification, and the note costs nothing.
    classes = {item["name"]: item["classification"] for item in level.algorithms["key_exchange"]}
    assert classes["diffie-hellman-group-exchange-sha256"] == "NOT_APPROVED_AFTER_2030"
    assert level.confidentiality_score == base.confidentiality_score
    # A method the profile rejects is a breach already; it is not also "not observed".
    assert sum("ssh_key_exchange_strength" in item for item in level.rule_findings) == 1
    # Not offered, not mentioned.
    without = _probed(monkeypatch, engine, "ssh", _ssh_offering("ecdh-sha2-nistp384"), "NC")
    assert not any("ssh_key_exchange_strength" in item for item in without.rule_findings)


def test_an_unmeasured_method_beside_a_measured_one_is_a_note_and_nothing_more(ssh_not_measured, monkeypatch):
    engine = ssh_not_measured
    measured = _probed(monkeypatch, engine, "ssh", _ssh_offering("ecdh-sha2-nistp384"), "NC")
    noted = _probed(monkeypatch, engine, "ssh", _ssh_offering("ecdh-sha2-nistp384", "diffie-hellman-group-exchange-sha256"), "NC")
    assert any("ssh_key_exchange_strength" in item for item in noted.rule_findings)
    assert noted.negotiated_group == "ecdh-sha2-nistp384"
    assert (noted.readiness_band, noted.confidentiality_score, noted.pq_readiness) == (
        measured.readiness_band, measured.confidentiality_score, measured.pq_readiness) == (2, 100, "classical_only")
    # The order on the wire does not decide which method is taken as the key exchange.
    swapped = _probed(monkeypatch, engine, "ssh", _ssh_offering("diffie-hellman-group-exchange-sha256", "ecdh-sha2-nistp384"), "NC")
    assert (swapped.negotiated_group, swapped.readiness_band) == ("ecdh-sha2-nistp384", 2)
    # A better class on offer decides, and the unmeasured method is still only a note.
    hybrid = _probed(monkeypatch, engine, "ssh", _ssh_offering("diffie-hellman-group-exchange-sha256", "mlkem768x25519-sha256"), "NC")
    assert (hybrid.negotiated_group, hybrid.readiness_band) == ("mlkem768x25519-sha256", 4)


def test_an_endpoint_whose_key_exchange_cannot_be_measured_gets_no_band(ssh_not_measured, monkeypatch):
    """Unknown must not read as good or bad: no band and no confidentiality score."""
    engine = ssh_not_measured
    offer = _ssh_offering("diffie-hellman-group-exchange-sha256", "diffie-hellman-group1-sha1")
    only = _probed(monkeypatch, engine, "ssh", offer, "NC")
    assert only.negotiated_group == "diffie-hellman-group-exchange-sha256"
    assert (only.readiness_band, only.confidentiality_score, only.pq_readiness) == (None, None, "unknown")
    assert only.confidentiality_explanation.startswith("Not measured (key exchange diffie-hellman-group-exchange-sha256")
    assert any("ssh_key_exchange_strength" in item for item in only.rule_findings)
    # What was read is still reported: the host keys, and a method the profile rejects.
    assert only.authentication_score is not None
    assert any("unapproved_algorithm_offered" in item and "diffie-hellman-group1-sha1" in item for item in only.rule_findings)
    # At a level that marks nothing, the same server is measured as before.
    base = _probed(monkeypatch, engine, "ssh", offer)
    assert base.confidentiality_score is not None and base.pq_readiness == "classical_only" and base.readiness_band is not None


# The ISM's key exchange at SECRET and TOP SECRET (ISM-1759, ISM-1761, ISM-1762)
# --------------------------------------------------------------------------------------

AFTER_2030, REJECTED = "NOT_APPROVED_AFTER_2030", "NOT_APPROVED"


@pytest.mark.parametrize("group, protected, secret, top_secret", [
    ("secp384r1", AFTER_2030, AFTER_2030, AFTER_2030),
    ("p-521", AFTER_2030, AFTER_2030, AFTER_2030),
    ("secp256r1", AFTER_2030, AFTER_2030, REJECTED),          # ISM-1762
    ("x25519", AFTER_2030, REJECTED, REJECTED),               # ISM-1761, ISM-1762
    ("x448", AFTER_2030, REJECTED, REJECTED),
    ("ffdhe2048", AFTER_2030, REJECTED, REJECTED),            # ISM-1759
    ("ffdhe3072", AFTER_2030, AFTER_2030, AFTER_2030),
    # ISM-1995 and ISM-1996 apply at every level.
    ("MLKEM1024", "APPROVED", "APPROVED", "APPROVED"),
    ("MLKEM768", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
    ("X25519MLKEM768", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
    ("SecP256r1MLKEM768", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
    ("SecP384r1MLKEM1024", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
    ("MLKEM512", REJECTED, REJECTED, REJECTED),
    ("rsa_kx", REJECTED, REJECTED, REJECTED),
])
def test_ism_tls_groups_by_level(group, protected, secret, top_secret):
    engine = RuleEngine("asd_ism")
    assert [engine.at(level).classify_key_exchange(group) for level in ("P", "S", "TS")] == [protected, secret, top_secret]


@pytest.mark.parametrize("method, protected, secret, top_secret", [
    ("ecdh-sha2-nistp384", AFTER_2030, AFTER_2030, AFTER_2030),
    ("ecdh-sha2-nistp256", AFTER_2030, AFTER_2030, REJECTED),
    ("curve25519-sha256", AFTER_2030, REJECTED, REJECTED),
    ("curve25519-sha256@libssh.org", AFTER_2030, REJECTED, REJECTED),
    ("diffie-hellman-group14-sha256", AFTER_2030, REJECTED, REJECTED),      # 2048 bits
    ("diffie-hellman-group15-sha512", AFTER_2030, AFTER_2030, AFTER_2030),  # 3072 bits
    ("diffie-hellman-group-exchange-sha256", AFTER_2030, AFTER_2030, AFTER_2030),
    ("sntrup761x25519-sha512", AFTER_2030, REJECTED, REJECTED),
    ("mlkem768x25519-sha256", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
    ("mlkem768nistp256-sha256", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
    ("mlkem1024nistp384-sha384", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
    ("diffie-hellman-group1-sha1", REJECTED, REJECTED, REJECTED),
])
def test_ism_ssh_key_exchange_by_level(method, protected, secret, top_secret):
    engine = RuleEngine("asd_ism")
    assert [engine.at(level).classify_ssh("key_exchange", method) for level in ("P", "S", "TS")] == [protected, secret, top_secret]


@pytest.mark.parametrize("group, protected, secret, top_secret", [
    ("ECP_384", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
    ("MODP_3072", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
    ("ECP_521", AFTER_2030, AFTER_2030, AFTER_2030),
    ("ECP_256", AFTER_2030, AFTER_2030, REJECTED),
    ("MODP_2048", AFTER_2030, REJECTED, REJECTED),
    ("CURVE25519", AFTER_2030, REJECTED, REJECTED),
    ("CURVE448", AFTER_2030, REJECTED, REJECTED),
    ("ML_KEM_1024", "APPROVED", "APPROVED", "APPROVED"),
    ("ML_KEM_768", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
    ("ML_KEM_512", REJECTED, REJECTED, REJECTED),             # ISM-1995, as on TLS
    ("MODP_1024", REJECTED, REJECTED, REJECTED),
])
def test_ism_ike_groups_by_level(group, protected, secret, top_secret):
    engine = RuleEngine("asd_ism")
    assert [engine.at(level).classify_ipsec("dh_groups", group) for level in ("P", "S", "TS")] == [protected, secret, top_secret]


def test_every_name_in_a_base_key_exchange_table_is_placed_at_each_level():
    # A level replaces the whole table, so a name left out would silently become unknown.
    engine = RuleEngine("asd_ism")

    def names(table):
        return {str(name).lower() for group in table.values() for name in group or []}

    for level in ("S", "TS"):
        view = engine.at(level).rules
        assert names(view["key_exchange_groups"]) == names(engine.rules["key_exchange_groups"])
        assert names(view["ssh"]["key_exchange"]) == names(engine.rules["ssh"]["key_exchange"])
        assert names(view["ipsec"]["dh_groups"]) == names(engine.rules["ipsec"]["dh_groups"])


def test_verify_scores_at_the_targets_level(key_exchange_by_level):
    # pqc verify re-scores with its own arithmetic. It has to read the tables of the target's
    # level, as the scanner does, or every target at a level with its own tables is a DIFF.
    from pqc_scan.verify import independent_scores

    engine = key_exchange_by_level
    facts = {
        "group": "X25519MLKEM768", "pq_groups": ["X25519MLKEM768"], "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384", "leaf_signature": "sha384WithRSAEncryption",
        "leaf_hash": "sha384", "leaf_key": "rsaEncryption 3072", "intermediate_signatures": [],
        "validation_failures": [], "leaf_not_after": "Jan 1 2027 00:00:00 GMT",
    }
    for level in (None, "NC", "S"):
        target = {"criticality": "medium", "data_lifetime_years": 0, "classification": level}
        assert independent_scores(facts, target, "asd_ism")[0] == _tls(engine, "X25519MLKEM768", level).confidentiality_score, level
    # The made-up table at NC rejects the group; the base table does not.
    assert independent_scores(facts, {"criticality": "medium", "classification": "NC"}, "asd_ism")[0] == 100
    # Key sizes follow the level too: RSA 2048 meets the base minimum and not the one at S.
    small = {**facts, "leaf_key": "rsaEncryption 2048"}
    base = independent_scores(small, {"criticality": "medium"}, "asd_ism")[1]
    secret = independent_scores(small, {"criticality": "medium", "classification": "S"}, "asd_ism")[1]
    assert secret > base


# --------------------------------------------------------------------------------------
# The ISM's hashes at SECRET and TOP SECRET (ISM-1767, ISM-1768)
# --------------------------------------------------------------------------------------

@pytest.mark.parametrize("signature, protected, secret, top_secret", [
    ("sha384WithRSAEncryption", AFTER_2030, AFTER_2030, AFTER_2030),
    ("ecdsa-with-SHA384", AFTER_2030, AFTER_2030, AFTER_2030),
    ("ecdsa-with-SHA512", AFTER_2030, AFTER_2030, AFTER_2030),
    ("sha256WithRSAEncryption", AFTER_2030, AFTER_2030, REJECTED),     # ISM-1768
    ("ecdsa-with-SHA256", AFTER_2030, AFTER_2030, REJECTED),
    ("sha224WithRSAEncryption", AFTER_2030, REJECTED, REJECTED),       # ISM-1767
    ("ecdsa-with-SHA224", AFTER_2030, REJECTED, REJECTED),
    ("sha1WithRSAEncryption", REJECTED, REJECTED, REJECTED),
    ("ML-DSA-87", "APPROVED", "APPROVED", "APPROVED"),
    ("ML-DSA-65", "TRANSITIONAL", "TRANSITIONAL", "TRANSITIONAL"),
])
def test_ism_certificate_signatures_by_level(signature, protected, secret, top_secret):
    engine = RuleEngine("asd_ism")
    assert [engine.at(level).classify_signature(signature) for level in ("P", "S", "TS")] == [protected, secret, top_secret]


def test_ism_hash_tables_by_level():
    engine = RuleEngine("asd_ism")

    def class_of(level: str, name: str) -> str:
        return next(cls for cls, names in engine.at(level).rules["hashes"].items() if name in (names or []))

    assert [class_of(level, "sha256") for level in ("P", "S", "TS")] == [AFTER_2030, AFTER_2030, REJECTED]
    assert [class_of(level, "sha224") for level in ("P", "S", "TS")] == [AFTER_2030, REJECTED, REJECTED]
    assert [class_of(level, "sha384") for level in ("P", "S", "TS")] == ["APPROVED"] * 3
    # A level replaces the whole table, so every name of the base table has to be placed.
    for level in ("S", "TS"):
        names = {name for group in engine.at(level).rules["hashes"].values() for name in group or []}
        assert names == {name for group in engine.rules["hashes"].values() for name in group or []}
        assert [item["pattern"] for item in engine.at(level).rules["signature_patterns"]] == [
            item["pattern"] for item in engine.rules["signature_patterns"]
        ]


def test_a_rejected_hash_is_named_even_when_the_signature_name_does_not_carry_it():
    # RSA-PSS: the hash is a parameter, not part of the algorithm name.
    from pqc_scan.models import CertificateData, HostFinding
    from pqc_scan.scoring import Scorer

    engine = RuleEngine("asd_ism")

    def scored(level: str, sig_hash: str):
        certificate = CertificateData(
            fingerprint_sha256="b" * 64, subject_cn="pss.example", pub_key_algo="RSA", pub_key_size=3072,
            sig_algo="rsassaPss", sig_hash=sig_hash, usages=["x.example:443 (tls)"],
        )
        finding = HostFinding(
            target=Target(hostname="x.example", classification=level), service="tls", tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1", pq_status="not_supported",
            certificate_fingerprints=["b" * 64],
        )
        scorer = Scorer(engine)
        scorer.calculate_scores(finding, {"b" * 64: certificate}, engine)
        scorer.assign_readiness_band(finding)
        return finding

    fine = scored("TS", "sha384")
    assert not any(item.startswith("signature_not_approved") for item in fine.rule_findings) and fine.readiness_band == 2
    at_secret = scored("S", "sha256")
    assert not any(item.startswith("signature_not_approved") for item in at_secret.rule_findings)
    rejected = scored("TS", "sha256")
    assert "signature_not_approved (ISM-0471, ISM-1768)" in rejected.rule_findings and rejected.readiness_band == 1
    assert "signature_not_approved (ISM-0471)" in scored("OS", "sha1").rule_findings


# Cipher suites accepted by name (the check tls.cipher_suites)
# --------------------------------------------------------------------------------------

def test_every_spelling_of_a_suite_comes_to_its_iana_name():
    assert profile.suite_iana_name("ECDHE-RSA-AES128-GCM-SHA256") == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    assert profile.suite_iana_name("ecdhe-rsa-aes128-gcm-sha256") == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    assert profile.suite_iana_name("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    assert profile.suite_iana_name("ECDHE-RSA-AES128-SHA") == "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
    assert profile.suite_iana_name("AES128-CCM8") == "TLS_RSA_WITH_AES_128_CCM_8"
    assert profile.suite_iana_name("TLS_AES_256_GCM_SHA384") == "TLS_AES_256_GCM_SHA384"
    assert profile.suite_iana_name("MADE-UP-SUITE") is None and profile.suite_iana_name(None) is None
    # Suites the OpenSSL of this test run may not have, and another build does.
    assert profile.suite_iana_name("SEED-SHA") == "TLS_RSA_WITH_SEED_CBC_SHA"
    assert profile.suite_iana_name("DHE-RSA-SEED-SHA") == "TLS_DHE_RSA_WITH_SEED_CBC_SHA"
    assert profile.suite_iana_name("IDEA-CBC-SHA") == "TLS_RSA_WITH_IDEA_CBC_SHA"
    assert profile.suite_iana_name("DES-CBC3-SHA") == "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
    assert profile.suite_iana_name("RC4-SHA") == "TLS_RSA_WITH_RC4_128_SHA"


def test_the_suite_table_covers_what_this_openssl_can_negotiate():
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    names = [item["name"] for item in context.get_ciphers() if "PSK" not in item["name"] and "SRP" not in item["name"]]
    assert names
    assert [name for name in names if profile.suite_iana_name(name) is None] == []
    # Every suite the raw fallback hello can report is in the table too.
    assert [name for name in profile.tls12_fallback_suites().values() if profile.suite_iana_name(name) is None] == []


SUITE_LISTS = '''  cipher_suites:
    "TLSv1.2":
      - "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
      - "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
    "TLSv1.3":
      - "TLS_AES_256_GCM_SHA384"
'''


@pytest.fixture
def suites_by_name(rules_copy):
    """The ISM with a made-up list of suites, the check on, and stricter lists at NC."""
    path = rules_copy / "asd_ism.yaml"
    _rewrite(path, '  approved_versions: ["TLSv1.3"]                      # ISM-1139\n',
             '  approved_versions: ["TLSv1.3"]                      # ISM-1139\n' + SUITE_LISTS)
    _rewrite(path, '  "tls.cipher_suites": "not_in_standard"\n', '  "tls.cipher_suites": "on"\n')
    _rewrite(path, "\nlevels:\n", '''
levels:
  "NC":
    tls:
      cipher_suites:
        "TLSv1.3": ["TLS_CHACHA20_POLY1305_SHA256"]
    controls:
      "cipher_suite_not_accepted": "ISM-1369"
''')
    _rewrite(rules_copy / "scoring.yaml", '    "cipher_not_aes_gcm": 20\n',
             '    "cipher_not_aes_gcm": 20\n    "cipher_suite_not_accepted": 30\n')
    return RuleEngine("asd_ism")


def _suite(engine, suite: str, version: str, level: str | None = None, accepted: list[str] | None = None):
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    finding = HostFinding(
        target=Target(hostname="x.example", classification=level), service="tls", tls_version=version,
        cipher_suite=suite, negotiated_group="secp384r1", pq_status="not_supported",
        accepted_cipher_suites=accepted or [],
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def _named(finding, key: str) -> list[str]:
    return [item for item in finding.rule_findings if item.startswith(key)]


def test_a_suite_on_the_list_is_accepted_under_either_name(suites_by_name):
    for name in ("ECDHE-RSA-AES256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"):
        assert _named(_suite(suites_by_name, name, "TLSv1.2"), "cipher_suite_not_accepted") == []
    assert _named(_suite(suites_by_name, "TLS_AES_256_GCM_SHA384", "TLSv1.3"), "cipher_suite_not_accepted") == []


def test_a_suite_that_is_not_on_the_list_is_named_and_charged(suites_by_name):
    listed = _suite(suites_by_name, "ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2")
    other = _suite(suites_by_name, "ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2")
    assert _named(other, "cipher_suite_not_accepted") == ["cipher_suite_not_accepted: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
    assert "cipher_suite_not_accepted: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (+30)" in other.confidentiality_explanation
    # The same cipher inside, a MAC the list does not have: only the name tells them apart.
    sha1 = _suite(suites_by_name, "ECDHE-RSA-AES128-SHA", "TLSv1.2")
    assert _named(sha1, "cipher_suite_not_accepted") == ["cipher_suite_not_accepted: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"]
    assert listed.confidentiality_score is not None


def test_a_suite_is_judged_by_the_list_of_its_own_version(suites_by_name):
    # On the TLS 1.3 list, and negotiated on a version that has no list: not accepted.
    old = _suite(suites_by_name, "ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.1")
    assert _named(old, "cipher_suite_not_accepted")
    # A TLS 1.2 name is not on the TLS 1.3 list, and the other way round.
    assert _named(_suite(suites_by_name, "TLS_AES_128_GCM_SHA256", "TLSv1.3"), "cipher_suite_not_accepted")


def test_a_name_with_no_known_iana_form_is_on_no_list(suites_by_name):
    odd = _suite(suites_by_name, "MADE-UP-SUITE", "TLSv1.2")
    assert _named(odd, "cipher_suite_not_accepted") == ["cipher_suite_not_accepted: MADE-UP-SUITE"]


def test_the_suite_list_of_the_targets_level_is_used_with_its_reference(suites_by_name):
    assert _named(_suite(suites_by_name, "TLS_AES_256_GCM_SHA384", "TLSv1.3", "NC"), "cipher_suite_not_accepted") == [
        "cipher_suite_not_accepted (ISM-1369): TLS_AES_256_GCM_SHA384"
    ]
    assert _named(_suite(suites_by_name, "TLS_CHACHA20_POLY1305_SHA256", "TLSv1.3", "NC"), "cipher_suite_not_accepted") == []
    # The level's tls block names TLS 1.3 only, so TLS 1.2 has no accepted suite there.
    assert _named(_suite(suites_by_name, "ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", "NC"), "cipher_suite_not_accepted")


def test_with_a_deep_scan_an_accepted_suite_off_the_list_counts(suites_by_name):
    accepted = ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
    finding = _suite(suites_by_name, "ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", accepted=accepted)
    assert _named(finding, "cipher_suite_not_accepted") == []
    assert any(item.startswith("unapproved_cipher_accepted") and "1 suite(s)" in item for item in finding.rule_findings)
    clean = _suite(suites_by_name, "ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", accepted=accepted[:1])
    assert not _named(clean, "unapproved_cipher_accepted")


def test_verify_and_the_scanner_agree_on_a_suite_off_the_list(suites_by_name):
    from pqc_scan.verify import independent_scores

    facts = {
        "group": "secp384r1", "pq_groups": [], "tls_version": "TLSv1.2",
        "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256", "leaf_signature": "sha384WithRSAEncryption",
        "leaf_hash": "sha384", "leaf_key": "rsaEncryption 3072", "intermediate_signatures": [],
        "validation_failures": [], "leaf_not_after": "Jan 1 2027 00:00:00 GMT",
    }
    target = {"criticality": "low", "data_lifetime_years": 0}
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    finding = HostFinding(
        target=Target(hostname="x.example", criticality="low"), service="tls", tls_version="TLSv1.2",
        cipher_suite="ECDHE-RSA-AES128-GCM-SHA256", negotiated_group="secp384r1", pq_status="not_supported",
    )
    Scorer(suites_by_name).calculate_scores(finding, {}, suites_by_name)
    assert independent_scores(facts, target, "asd_ism")[0] == finding.confidentiality_score


@pytest.mark.parametrize(("old", "new", "expected"), [
    ('      - "TLS_AES_256_GCM_SHA384"\n', '      - "TLS_AES_256_GCM_SHA999"\n', "TLS_AES_256_GCM_SHA999 is not an IANA cipher suite name"),
    ('      - "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"\n', '      - "ECDHE-RSA-AES256-GCM-SHA384"\n', "ECDHE-RSA-AES256-GCM-SHA384 is not an IANA cipher suite name"),
    ('        "TLSv1.3": ["TLS_CHACHA20_POLY1305_SHA256"]\n', '        "TLSv1.3": ["TLS_CHACHA20_POLY1305"]\n', "levels.NC.tls.cipher_suites.TLSv1.3: TLS_CHACHA20_POLY1305 is not"),
    (SUITE_LISTS, "", "checks.tls.cipher_suites is on but the profile has no tls.cipher_suites"),
    ('    "cipher_suite_not_accepted": 30\n', "", "checks.tls.cipher_suites is on but the scoring file has no"),
])
def test_a_suite_list_that_cannot_work_stops_the_load(suites_by_name, rules_copy, old, new, expected):
    name = "scoring.yaml" if old.startswith('    "cipher_suite_not_accepted"') else "asd_ism.yaml"
    _rewrite(rules_copy / name, old, new)
    with pytest.raises(profile.ProfileError, match=re.escape(expected)):
        RuleEngine("asd_ism")


# --------------------------------------------------------------------------------------
# A check that is no part of the standard
# --------------------------------------------------------------------------------------

def test_a_check_that_is_no_part_of_the_standard_is_not_listed_as_not_assessed(rules_copy, tmp_path):
    """"Not assessed" has to mean a gap. A rule the standard does not have is not one."""
    _switch(rules_copy, "tls.capability", to="not_in_standard")
    _switch(rules_copy, "domain.spf")
    engine = RuleEngine("asd_ism")
    assert "tls.capability" in engine.checks_not_in_standard()
    assert engine.checks_off() == ["domain.spf"]
    assert not engine.check_on("tls.capability")
    html, _, _, _ = _one_finding_report(engine, tmp_path / "report")
    assert "<b>Not assessed under this profile:</b> domain.spf." in html
    assert "tls.capability" not in html and "not_in_standard" not in html


def test_a_check_that_is_no_part_of_the_standard_raises_nothing(rules_copy):
    before = _weak_tls12(RuleEngine("asd_ism"))
    assert any("capability_exceeds_default_negotiation" in item for item in before.rule_findings)
    _switch(rules_copy, "tls.capability", to="not_in_standard")
    after = _weak_tls12(RuleEngine("asd_ism"))
    assert not any("capability_exceeds_default_negotiation" in item for item in after.rule_findings)
    assert after.confidentiality_score == before.confidentiality_score


def test_the_coverage_page_has_to_name_a_check_that_is_no_part_of_the_standard(rules_copy):
    from pqc_scan import checks

    assert checks.check_coverage_doc_is_complete("asd_ism").ok
    _switch(rules_copy, "domain.dkim", to="not_in_standard")
    result = checks.check_coverage_doc_is_complete("asd_ism")
    assert not result.ok
    assert "domain.dkim is marked not_in_standard and docs/ism-coverage.md does not name it" in result.detail


def test_a_check_the_profile_leaves_out_is_not_assessed_not_gone(rules_copy):
    # A check the engine gains later must not vanish from a profile's reports by default.
    path = rules_copy / "asd_ism.yaml"
    _rewrite(path, '  "tls.cipher_suites": "not_in_standard"\n', "")
    engine = RuleEngine("asd_ism")
    assert engine.checks_off() == ["tls.cipher_suites"]
    assert "tls.cipher_suites" not in engine.checks_not_in_standard()


# --------------------------------------------------------------------------------------
# Certificate limits by role: leaf, intermediate, root
# --------------------------------------------------------------------------------------

ROLE_RULES = '''
levels:
  "NC":
    certificates:
      "leaf":
        max_days: 400
      "intermediate":
        max_days: 2000
        allowed_curves: ["secp384r1"]
      "root":
        max_days: 8000
    key_sizes:
      "RSA":
        minimum_bits: 2048
        preferred_bits: 2048
        by_role:
          "root":
            minimum_bits: 4096
    controls:
      "certificate_validity_too_long": "ISM-1139"
      "certificate_root": "ISM-1139"
'''


@pytest.fixture
def roles(rules_copy):
    """The ISM with made-up limits by certificate role at NC and the validity check on."""
    path = rules_copy / "asd_ism.yaml"
    _rewrite(path, "\nlevels:\n", ROLE_RULES)
    _rewrite(path, '  "certificate.validity": "not_in_standard"\n', '  "certificate.validity": "on"\n')
    _rewrite(rules_copy / "scoring.yaml", "  classification_curve_violation: 30\n",
             "  classification_curve_violation: 30\n  certificate_validity_too_long: 15\n")
    return RuleEngine("asd_ism")


def _cert(name: str, days: int = 300, algorithm: str = "RSA", bits: int = 4096, curve: str | None = None, root: bool = False):
    from pqc_scan.models import CertificateData

    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    return CertificateData(
        fingerprint_sha256=name.ljust(64, "0"), subject_cn=name, issuer="CN=issuer", pub_key_algo=algorithm,
        pub_key_size=bits, pub_key_curve=curve, sig_algo="sha384WithRSAEncryption", sig_hash="sha384",
        sig_classification="NOT_APPROVED_AFTER_2030", not_before=start, not_after=start + datetime.timedelta(days=days), is_self_signed=root, is_ca=name != "leaf",
    )


def _chain(engine, level: str | None, *certificates):
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    by_print = {certificate.fingerprint_sha256: certificate for certificate in certificates}
    finding = HostFinding(
        target=Target(hostname="x.example", classification=level), service="tls", tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1", pq_status="not_supported",
        certificate_fingerprints=list(by_print),
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, by_print, engine)
    scorer.assign_readiness_band(finding)
    return finding


def _full_chain(**changes):
    parts = {"leaf": _cert("leaf"), "inter": _cert("inter", days=1500), "root": _cert("root", days=7000, root=True)}
    parts.update(changes)
    return parts["leaf"], parts["inter"], parts["root"]


def test_a_chain_inside_every_limit_raises_nothing(roles):
    finding = _chain(roles, "NC", *_full_chain())
    assert [item for item in finding.rule_findings if "certificate" in item or "key_size_below_minimum" in item] == []


def test_validity_is_judged_by_the_limit_of_each_role(roles):
    clean = _chain(roles, "NC", *_full_chain())
    long_leaf = _chain(roles, "NC", *_full_chain(leaf=_cert("leaf", days=401)))
    assert "certificate_validity_too_long (ISM-1139): leaf leaf, 401 days, limit 400" in long_leaf.rule_findings
    assert long_leaf.authentication_score == clean.authentication_score + 15
    assert "certificate_validity_too_long (ISM-1139): leaf leaf, 401 days, limit 400 (+15)" in long_leaf.authentication_explanation
    # The limit itself is inside it.
    assert _named(_chain(roles, "NC", *_full_chain(leaf=_cert("leaf", days=400))), "certificate_validity_too_long") == []
    # 1500 days is fine for an intermediate and far too long for a leaf.
    assert _named(_chain(roles, "NC", *_full_chain(inter=_cert("inter", days=2001))), "certificate_validity_too_long") == [
        "certificate_validity_too_long (ISM-1139): intermediate inter, 2001 days, limit 2000"
    ]
    assert _named(_chain(roles, "NC", *_full_chain(root=_cert("root", days=8001, root=True))), "certificate_validity_too_long") == [
        "certificate_validity_too_long (ISM-1139): root root, 8001 days, limit 8000"
    ]


def test_two_certificates_over_their_limit_are_both_named_and_charged_once(roles):
    clean = _chain(roles, "NC", *_full_chain())
    both = _chain(roles, "NC", *_full_chain(leaf=_cert("leaf", days=500), inter=_cert("inter", days=2500)))
    assert len(_named(both, "certificate_validity_too_long")) == 2
    assert both.authentication_score == clean.authentication_score + 15


def test_a_role_can_have_its_own_minimum_key_size(roles):
    small_root = _chain(roles, "NC", *_full_chain(root=_cert("root", days=7000, bits=2048, root=True)))
    assert _named(small_root, "key_size_below_minimum") == [
        "key_size_below_minimum (ISM-0472/0474/0475/0476): root root, RSA 2048 bits, minimum 4096"
    ]
    # The same size is inside the general minimum, which is the one for an intermediate.
    assert _named(_chain(roles, "NC", *_full_chain(inter=_cert("inter", days=1500, bits=2048))), "key_size_below_minimum") == []
    assert _named(_chain(roles, "NC", *_full_chain(inter=_cert("inter", days=1500, bits=1024))), "key_size_below_minimum")
    assert roles.at("NC").minimum_key_bits("RSA", "root") == 4096 and roles.at("NC").minimum_key_bits("RSA", "leaf") == 2048


def test_the_curve_list_of_a_role_is_applied_to_that_role(roles):
    wrong = _chain(roles, "NC", *_full_chain(inter=_cert("inter", days=1500, algorithm="ECDSA", bits=256, curve="secp256r1")))
    assert any(item.startswith("classification_curve_violation") and "intermediate inter, secp256r1" in item for item in wrong.rule_findings)
    right = _chain(roles, "NC", *_full_chain(inter=_cert("inter", days=1500, algorithm="ECDSA", bits=384, curve="P-384")))
    assert _named(right, "classification_curve_violation") == []


def test_a_role_the_server_did_not_send_is_not_observed(roles):
    leaf, inter, _ = _full_chain()
    full = _chain(roles, "NC", *_full_chain())
    short = _chain(roles, "NC", leaf, inter)
    assert "certificate_root (ISM-1139) (not observed: the server sent no root certificate)" in short.rule_findings
    assert (short.authentication_score, short.readiness_band) == (full.authentication_score, full.readiness_band)
    assert not any("not observed" in item for item in full.rule_findings)


def test_a_profile_that_names_no_other_role_judges_the_leaf_alone(roles):
    # The base level names no role, as the ISM does: a weak intermediate is not this check's business.
    weak = _full_chain(inter=_cert("inter", days=9000, bits=1024), root=_cert("root", days=9000, bits=1024, root=True))
    base = _chain(roles, None, *weak)
    assert _named(base, "key_size_below_minimum") == [] and _named(base, "certificate_validity_too_long") == []
    assert not any("not observed" in item for item in base.rule_findings)
    assert roles.judged_roles() == ["leaf"] and roles.at("NC").judged_roles() == ["leaf", "intermediate", "root"]
    assert RuleEngine("asd_ism").at("TS").judged_roles() == ["leaf"]


@pytest.mark.parametrize(("old", "new", "expected"), [
    ('      "root":\n        max_days: 8000\n', '      "issuer":\n        max_days: 8000\n', "levels.NC.certificates.issuer: not a certificate role"),
    ('          "root":\n            minimum_bits: 4096\n', '          "ca":\n            minimum_bits: 4096\n', "levels.NC.key_sizes.RSA.by_role.ca: not a certificate role"),
    ("  certificate_validity_too_long: 15\n", "", "checks.certificate.validity is on but the scoring file has no"),
])
def test_role_rules_that_cannot_work_stop_the_load(roles, rules_copy, old, new, expected):
    name = "scoring.yaml" if old.startswith("  certificate_validity_too_long") else "asd_ism.yaml"
    _rewrite(rules_copy / name, old, new)
    with pytest.raises(profile.ProfileError, match=re.escape(expected)):
        RuleEngine("asd_ism")


# --------------------------------------------------------------------------------------
# The type of a certificate's own key (the check certificate.key_type)
# --------------------------------------------------------------------------------------

def test_a_leaf_key_of_a_type_the_profile_rejects_is_named():
    engine = RuleEngine("asd_ism")
    rejected = _chain(engine, None, _cert("leaf", algorithm="Ed25519", bits=256, curve="ed25519"))
    assert "certificate_key_not_accepted (ISM-0471): Ed25519" in rejected.rule_findings
    assert rejected.readiness_band == 1
    fine = _chain(engine, None, _cert("leaf", algorithm="RSA", bits=3072))
    assert _named(fine, "certificate_key_not_accepted") == [] and fine.readiness_band == 2


def test_the_leaf_key_counts_as_the_weaker_of_key_and_signatures():
    engine = RuleEngine("asd_ism")
    weights = engine.scoring["authentication"]["signature_algorithm"]
    same = _chain(engine, None, _cert("leaf", algorithm="RSA", bits=3072))
    worse = _chain(engine, None, _cert("leaf", algorithm="DSA", bits=3072))
    # RSA is in the same class as the signature on it, so it adds nothing. DSA is not approved.
    assert "leaf key" not in same.authentication_explanation
    extra = weights["NOT_APPROVED"] - weights["NOT_APPROVED_AFTER_2030"]
    assert f"leaf key DSA -> NOT_APPROVED (+{extra})" in worse.authentication_explanation
    assert worse.authentication_score == min(100, same.authentication_score + extra)


def test_the_key_type_is_judged_by_the_table_of_the_targets_level(rules_copy):
    _rewrite(rules_copy / "asd_ism.yaml", "\nlevels:\n", '''
levels:
  "NC":
    public_key_algorithms:
      "RSA": "NOT_APPROVED"
      "ECDSA": "NOT_APPROVED_AFTER_2030"
''')
    engine = RuleEngine("asd_ism")
    leaf = _cert("leaf", algorithm="RSA", bits=3072)
    assert _named(_chain(engine, None, leaf), "certificate_key_not_accepted") == []
    assert _named(_chain(engine, "NC", leaf), "certificate_key_not_accepted") == ["certificate_key_not_accepted (ISM-0471): RSA"]


def test_with_the_key_type_check_off_the_key_is_not_judged(rules_copy):
    _switch(rules_copy, "certificate.key_type")
    engine = RuleEngine("asd_ism")
    finding = _chain(engine, None, _cert("leaf", algorithm="DSA", bits=3072))
    assert _named(finding, "certificate_key_not_accepted") == [] and "leaf key" not in finding.authentication_explanation


@pytest.fixture
def key_rules(roles, rules_copy):
    """The made-up role limits, with a minimum RSA exponent and key types a root may not have."""
    path = rules_copy / "asd_ism.yaml"
    _rewrite(path, '      "root":\n        max_days: 8000\n',
             '      "root":\n        max_days: 8000\n        not_accepted_key_types: ["ML-DSA-65", "SLH-DSA-SHA2-128"]\n')
    _rewrite(path, "        preferred_bits: 2048\n        by_role:\n",
             "        preferred_bits: 2048\n        minimum_exponent: 65537\n        by_role:\n")
    _rewrite(path, '      "certificate_root": "ISM-1139"\n',
             '      "certificate_root": "ISM-1139"\n      "root_key_type_not_accepted": "ISM-0471"\n')
    return RuleEngine("asd_ism")


def test_an_rsa_exponent_below_the_minimum_is_named(key_rules):
    small = _cert("leaf")
    small.pub_key_exponent = 3
    usual = _cert("leaf")
    usual.pub_key_exponent = 65537
    assert _named(_chain(key_rules, "NC", small, *_full_chain()[1:]), "key_exponent_below_minimum") == [
        "key_exponent_below_minimum: leaf leaf, exponent 3, minimum 65537"
    ]
    assert _named(_chain(key_rules, "NC", usual, *_full_chain()[1:]), "key_exponent_below_minimum") == []
    # Not read is not judged, and a level without the rule does not ask.
    assert _named(_chain(key_rules, "NC", *_full_chain()), "key_exponent_below_minimum") == []
    assert _named(_chain(key_rules, None, small), "key_exponent_below_minimum") == []


def test_the_exponent_is_read_from_a_real_certificate_and_kept_out_of_the_outputs():
    from pathlib import Path

    from pqc_scan.parsers import parse_certificate_pem

    text = (Path(__file__).parent / "golden" / "certs" / "rsa3072-chain.pem").read_text(encoding="ascii")
    end = "-----END CERTIFICATE-----"
    leaf = parse_certificate_pem(text.split(end)[0] + end, RuleEngine("asd_ism"))
    assert leaf.pub_key_algo == "RSA" and leaf.pub_key_exponent == 65537
    assert "pub_key_exponent" not in leaf.model_dump() and "pub_key_exponent" not in leaf.model_dump_json()


def test_a_role_may_bar_key_types_of_its_own(key_rules):
    def root(algorithm: str):
        return _cert("root", days=7000, algorithm=algorithm, bits=4096, root=True)

    leaf, inter, _ = _full_chain()
    barred = _chain(key_rules, "NC", leaf, inter, root("ML-DSA-65"))
    assert _named(barred, "root_key_type_not_accepted") == ["root_key_type_not_accepted (ISM-0471): root root, ML-DSA-65"]
    assert _named(_chain(key_rules, "NC", leaf, inter, root("ML-DSA-87")), "root_key_type") == []
    # The same key type in another role is not this rule's business.
    assert _named(_chain(key_rules, "NC", leaf, _cert("inter", days=1500, algorithm="ML-DSA-65"), root("ML-DSA-87")), "root_key_type") == []
    # A family whose parameter set was not read cannot be judged: not a pass, not a finding.
    unread = _chain(key_rules, "NC", leaf, inter, root("SLH-DSA"))
    assert _named(unread, "root_key_type_not_accepted") == []
    assert [item for item in unread.rule_findings if item.startswith("root_key_type")] == [
        "root_key_type (not observed: SLH-DSA key of root, its parameter set was not read)"
    ]
    # No root sent: the role is not observed at all.
    assert any(item.startswith("certificate_root") and "not observed" in item for item in _chain(key_rules, "NC", leaf, inter).rule_findings)


# --------------------------------------------------------------------------------------
# A classification can raise a finding (class_findings)
# --------------------------------------------------------------------------------------

CLASS_FINDINGS = '''\
  "key_exchange_groups":
    "TRANSITIONAL": ["made_up_kex"]
  "ipsec.dh_groups":
    "TRANSITIONAL": ["made_up_kex"]
  "ssh.key_exchange":
    "TRANSITIONAL": ["made_up_ssh_kex"]
  "signature_patterns":
    "NOT_APPROVED_AFTER_2030": ["made_up_signature", "made_up_second"]
  "public_key_algorithms":
    "NOT_APPROVED_AFTER_2030": ["made_up_key"]
  "ssh.macs":
    "NOT_APPROVED_AFTER_2030": ["made_up_mac"]
  "ipsec.encryption":
    "TRANSITIONAL": ["made_up_tag"]
'''


@pytest.fixture
def by_class(rules_copy):
    """The ISM with made-up findings attached to classifications, and a weight for one."""
    path = rules_copy / "asd_ism.yaml"
    # The ISM has a class_findings block of its own, so the made-up entries join it.
    _rewrite(path, "\nclass_findings:\n", "\nclass_findings:\n" + CLASS_FINDINGS)
    _rewrite(path, '  "tls_version_not_approved": "ISM-1139"\n',
             '  "tls_version_not_approved": "ISM-1139"\n  "made_up_mac": "ISM-0471"\n')
    _rewrite(rules_copy / "scoring.yaml", "  no_pq_group_offered: 20\n",
             '  no_pq_group_offered: 20\n  class_findings:\n    "made_up_mac": 5\n')
    return RuleEngine("asd_ism")


def test_the_key_exchange_in_use_raises_the_finding_of_its_class(by_class, monkeypatch):
    plain = RuleEngine("asd_ism")
    assert "made_up_kex: X25519MLKEM768" in _tls(by_class, "X25519MLKEM768").rule_findings
    assert _named(_tls(by_class, "MLKEM1024"), "made_up_kex") == []
    hybrid = _tls(by_class, "X25519MLKEM768")
    assert (hybrid.confidentiality_score, hybrid.readiness_band) == (_tls(plain, "X25519MLKEM768").confidentiality_score, 4)
    assert "made_up_kex: ML_KEM_768" in _probed(monkeypatch, by_class, "ipsec", _ike_choosing("ML_KEM_768")).rule_findings
    assert _named(_probed(monkeypatch, by_class, "ipsec", _ike_choosing("ML_KEM_1024")), "made_up_kex") == []
    # SSH: the method taken as the key exchange, not every method on offer.
    ssh = _probed(monkeypatch, by_class, "ssh", _ssh_offering("curve25519-sha256", "mlkem768x25519-sha256"))
    assert _named(ssh, "made_up_ssh_kex") == ["made_up_ssh_kex: mlkem768x25519-sha256"]


def test_every_certificate_received_is_judged_and_the_leaf_key_too(by_class):
    leaf, inter, root = _full_chain()
    finding = _chain(by_class, None, leaf, inter, root)
    expected = "sha384WithRSAEncryption on leaf, sha384WithRSAEncryption on inter, sha384WithRSAEncryption on root"
    assert f"made_up_signature: {expected}" in finding.rule_findings
    assert f"made_up_second: {expected}" in finding.rule_findings
    assert "made_up_key: RSA key of leaf" in finding.rule_findings
    plain = _chain(RuleEngine("asd_ism"), None, leaf, inter, root)
    assert (finding.authentication_score, finding.readiness_band) == (plain.authentication_score, plain.readiness_band)


def test_every_offered_mac_of_the_class_is_named_once_and_charged_once(by_class, monkeypatch):
    from pqc_scan.ssh_probe import SSHObservation

    def offering(*macs: str):
        return SSHObservation(
            banner="SSH-2.0-test", protocol_version="2.0", software="test", kex_algorithms=["ecdh-sha2-nistp384"],
            host_key_algorithms=["rsa-sha2-512"], ciphers=["aes256-gcm@openssh.com"], macs=list(macs),
        )

    clean = _probed(monkeypatch, by_class, "ssh", offering("hmac-sha2-512"))
    two = _probed(monkeypatch, by_class, "ssh", offering("hmac-sha2-512", "hmac-sha2-256", "hmac-sha2-256-etm@openssh.com"))
    assert _named(clean, "made_up_mac") == []
    assert _named(two, "made_up_mac") == ["made_up_mac (ISM-0471): hmac-sha2-256, hmac-sha2-256-etm@openssh.com"]
    assert "made_up_mac (ISM-0471): hmac-sha2-256, hmac-sha2-256-etm@openssh.com (+5)" in two.confidentiality_explanation
    assert two.confidentiality_explanation.count("made_up_mac") == 1
    assert two.readiness_band == clean.readiness_band


def test_an_ike_transform_raises_the_finding_of_its_class(by_class, monkeypatch):
    from pqc_scan.ike_probe import IKEObservation

    def choosing(encryption: str):
        return IKEObservation(responded=True, version_major=2, encryption=encryption, encryption_key_bits=256,
                              prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_384")

    assert "made_up_tag: ENCR_AES_GCM_12" in _probed(monkeypatch, by_class, "ipsec", choosing("ENCR_AES_GCM_12")).rule_findings
    assert _named(_probed(monkeypatch, by_class, "ipsec", choosing("ENCR_AES_GCM_16")), "made_up_tag") == []


def test_advice_that_repeats_the_states_advice_is_shown_once(by_class, rules_copy):
    from pqc_scan.remediation import actions_for

    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    action = 'action: "Plan the move to pure ML-KEM-1024. Keep the hybrid running until your clients support it."'
    assert text.count(action) == 1
    _rewrite(path, '    "tls_version_not_approved":\n      priority: 1\n',
             f'    "made_up_kex":\n      priority: 2\n      effort: "vendor"\n      {action}\n      why: "made up"\n'
             '    "tls_version_not_approved":\n      priority: 1\n')
    engine = RuleEngine("asd_ism")
    finding = _tls(engine, "X25519MLKEM768")
    assert _named(finding, "made_up_kex")
    actions = [item.action for item in actions_for(finding, engine)]
    assert actions.count("Plan the move to pure ML-KEM-1024. Keep the hybrid running until your clients support it.") == 1


def test_verify_and_the_scanner_agree_on_a_finding_by_class(by_class, rules_copy):
    from pqc_scan.verify import independent_scores

    _rewrite(rules_copy / "scoring.yaml", '  class_findings:\n    "made_up_mac": 5\n',
             '  class_findings:\n    "made_up_mac": 5\n    "made_up_kex": 4\n')
    engine = RuleEngine("asd_ism")
    facts = {
        "group": "X25519MLKEM768", "pq_groups": ["X25519MLKEM768"], "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384", "leaf_signature": "sha384WithRSAEncryption",
        "leaf_hash": "sha384", "leaf_key": "rsaEncryption 3072", "intermediate_signatures": [],
        "validation_failures": [], "leaf_not_after": "Jan 1 2027 00:00:00 GMT",
    }
    scanner = _tls(engine, "X25519MLKEM768")
    assert "made_up_kex: X25519MLKEM768 (+4)" in scanner.confidentiality_explanation
    assert independent_scores(facts, {"criticality": "medium", "data_lifetime_years": 0}, "asd_ism")[0] == scanner.confidentiality_score


def test_points_for_a_finding_no_control_names_stop_the_load(rules_copy):
    _rewrite(rules_copy / "nca_ncs2.scoring.yaml", '    "hpke_aead_not_accepted": 0\n', '    "made_up_nothing": 0\n')
    with pytest.raises(profile.ProfileError, match=re.escape(
            "scoring authentication.domain_finding_points.made_up_nothing: not a finding this profile's controls name")):
        RuleEngine("nca_ncs2")


@pytest.mark.parametrize(("old", "new", "expected"), [
    ('  "ssh.macs":\n', '  "ssh.mac":\n', "class_findings.ssh.mac: not a table findings can be attached to"),
    ('  "ssh.macs":\n    "NOT_APPROVED_AFTER_2030"', '  "ssh.macs":\n    "SEPARATE"', "class_findings.ssh.macs.SEPARATE: not a classification of this profile"),
    ('  "ssh.key_exchange":\n    "TRANSITIONAL"', '  "ssh.key_exchange":\n    "APPROVED"', "class_findings.ssh.key_exchange.APPROVED: the table puts no algorithm in this class"),
    ('    "made_up_mac": 5\n', '    "made_up_nothing": 5\n', "scoring confidentiality.class_findings.made_up_nothing: no class_findings entry raises this finding"),
])
def test_a_class_findings_block_that_cannot_work_stops_the_load(by_class, rules_copy, old, new, expected):
    name = "scoring.yaml" if old.startswith('    "made_up_mac": 5') else "asd_ism.yaml"
    _rewrite(rules_copy / name, old, new)
    with pytest.raises(profile.ProfileError, match=re.escape(expected)):
        RuleEngine("asd_ism")


# --------------------------------------------------------------------------------------
# A class finding can be a note (class_finding_notes)
# --------------------------------------------------------------------------------------

@pytest.fixture
def with_a_note(by_class, rules_copy):
    """The made-up finding of an IKE encryption class, listed as a note."""
    _rewrite(rules_copy / "asd_ism.yaml", "\nclass_finding_notes:\n", '\nclass_finding_notes:\n  - "made_up_tag"\n')
    return RuleEngine("asd_ism")


def test_a_class_finding_listed_as_a_note_is_marked_and_changes_no_number_and_no_band(by_class, with_a_note, monkeypatch):
    from pqc_scan.ike_probe import IKEObservation

    chosen = IKEObservation(responded=True, version_major=2, encryption="ENCR_AES_GCM_12", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_384")
    plain = _probed(monkeypatch, by_class, "ipsec", chosen)
    noted = _probed(monkeypatch, with_a_note, "ipsec", chosen)
    assert _named(plain, "made_up_tag") == ["made_up_tag: ENCR_AES_GCM_12"]
    assert _named(noted, "made_up_tag") == ["made_up_tag (informational): ENCR_AES_GCM_12"]
    assert (noted.confidentiality_score, noted.authentication_score, noted.readiness_band) == (
        plain.confidentiality_score, plain.authentication_score, plain.readiness_band,
    )
    assert "made_up_tag" not in noted.confidentiality_explanation


@pytest.mark.parametrize(("name", "old", "new", "expected"), [
    ("asd_ism.yaml", '  - "made_up_tag"\n', '  - "made_up_nothing"\n',
     "class_finding_notes.made_up_nothing: no class_findings entry raises this finding"),
    ("scoring.yaml", '    "made_up_mac": 5\n', '    "made_up_mac": 5\n    "made_up_tag": 3\n',
     "class_finding_notes.made_up_tag: a note has no points, and scoring confidentiality.class_findings gives it some"),
    ("scoring.yaml", '    - "weak_dh_parameters"\n', '    - "weak_dh_parameters"\n    - "made_up_tag"\n',
     "class_finding_notes.made_up_tag: a note moves no band, and readiness_band names it"),
    ("scoring.yaml", '        - "ipsec_encryption_not_aes_gcm"', '        - "made_up_tag"\n        - "ipsec_encryption_not_aes_gcm"',
     "class_finding_notes.made_up_tag: a note moves no band, and readiness_band names it"),
])
def test_a_note_that_costs_points_or_moves_a_band_stops_the_load(with_a_note, rules_copy, name, old, new, expected):
    _rewrite(rules_copy / name, old, new)
    with pytest.raises(profile.ProfileError, match=re.escape(expected)):
        RuleEngine("asd_ism")


def test_the_isms_own_note_has_no_weight_and_is_named_by_no_band_rule():
    engine = RuleEngine("asd_ism")
    notes = engine.rules["class_finding_notes"]
    assert notes == ["ipsec_integrity_not_approved_after_2030"]
    assert engine.class_findings("ipsec.integrity", "NOT_APPROVED_AFTER_2030") == notes
    assert all(engine.is_class_note(key) for key in notes) and not engine.is_class_note("ipsec_transform_not_accepted")


# --------------------------------------------------------------------------------------
# A rejected IKE transform is named (ipsec_transform_not_accepted)
# --------------------------------------------------------------------------------------

LEVEL_IKE_TRANSFORMS = """levels:
  "NC":
    ipsec:
      dh_groups:
        "APPROVED": ["ML_KEM_1024"]
        "TRANSITIONAL": ["ECP_384"]
        "NOT_APPROVED_AFTER_2030": []
        "REVIEW": []
        "NOT_APPROVED": ["MODP_2048"]
      encryption:
        "APPROVED": ["ENCR_AES_GCM_16_256"]
        "TRANSITIONAL": []
        "NOT_APPROVED_AFTER_2030": []
        "REVIEW": []
        "NOT_APPROVED": ["ENCR_AES_GCM_16_128"]
      prf:
        "APPROVED": ["PRF_HMAC_SHA2_512"]
        "TRANSITIONAL": []
        "NOT_APPROVED_AFTER_2030": []
        "REVIEW": []
        "NOT_APPROVED": ["PRF_HMAC_SHA2_256"]
      integrity:
        "APPROVED": ["NONE"]
        "TRANSITIONAL": []
        "NOT_APPROVED_AFTER_2030": []
        "REVIEW": []
        "NOT_APPROVED": ["AUTH_HMAC_SHA2_256_128"]
    controls:
      "ipsec_transform_not_accepted": "MADE-UP-7"
"""

IKE_FINDING = "ipsec_transform_not_accepted"


@pytest.fixture
def ike_by_level(rules_copy):
    """The ISM with made-up IKE tables at NC, a level it does not otherwise change. So these
    tests do not move when an ISM value does."""
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("\nlevels:\n") == 1 and '\n  "NC":' not in text
    path.write_text(text.replace("\nlevels:\n", "\n" + LEVEL_IKE_TRANSFORMS), encoding="utf-8")
    return RuleEngine("asd_ism")


def _ike(group="ECP_384", encryption="ENCR_AES_GCM_16", bits=256, prf="PRF_HMAC_SHA2_512", integrity="NONE"):
    from pqc_scan.ike_probe import IKEObservation

    return IKEObservation(
        responded=True, version_major=2, encryption=encryption, encryption_key_bits=bits,
        prf=prf, integrity=integrity, dh_group=group,
    )


def test_a_rejected_ike_group_is_named_and_adds_no_points(ike_by_level, monkeypatch):
    engine = ike_by_level
    accepted = _probed(monkeypatch, engine, "ipsec", _ike(), "NC")
    assert _named(accepted, IKE_FINDING) == []

    rejected = _probed(monkeypatch, engine, "ipsec", _ike(group="MODP_2048"), "NC")
    assert _named(rejected, IKE_FINDING) == ["ipsec_transform_not_accepted (MADE-UP-7): MODP_2048"]
    assert rejected.readiness_band == 1
    # Named, not charged. The class is the score, and every charge has a line.
    assert IKE_FINDING not in rejected.confidentiality_explanation
    assert IKE_FINDING not in rejected.authentication_explanation


def test_the_level_decides_which_ike_transform_is_rejected(ike_by_level, monkeypatch):
    engine = ike_by_level
    # The same gateway, judged without a level: the base table does not reject this group.
    assert not engine.is_not_accepted(engine.classify_ipsec("dh_groups", "MODP_2048"))
    assert _named(_probed(monkeypatch, engine, "ipsec", _ike(group="MODP_2048")), IKE_FINDING) == []
    assert _named(_probed(monkeypatch, engine, "ipsec", _ike(group="MODP_2048"), "NC"), IKE_FINDING) != []


def test_every_rejected_ike_transform_is_in_one_finding(ike_by_level, monkeypatch):
    gateway = _ike(
        group="MODP_2048", encryption="ENCR_AES_GCM_16", bits=128, prf="PRF_HMAC_SHA2_256",
        integrity="AUTH_HMAC_SHA2_256_128",
    )
    finding = _probed(monkeypatch, ike_by_level, "ipsec", gateway, "NC")
    # One finding for the gateway. The encryption transform carries the key length the table
    # rejected, since the same transform with another length is accepted.
    assert _named(finding, IKE_FINDING) == [
        "ipsec_transform_not_accepted (MADE-UP-7): MODP_2048, ENCR_AES_GCM_16_128, PRF_HMAC_SHA2_256, AUTH_HMAC_SHA2_256_128"
    ]


def test_a_rejected_prf_is_named_though_it_has_no_line_in_either_score(ike_by_level, monkeypatch):
    finding = _probed(monkeypatch, ike_by_level, "ipsec", _ike(prf="PRF_HMAC_SHA2_256"), "NC")
    assert _named(finding, IKE_FINDING) == ["ipsec_transform_not_accepted (MADE-UP-7): PRF_HMAC_SHA2_256"]
    assert finding.readiness_band == 1
    assert "PRF_HMAC_SHA2_256" not in finding.confidentiality_explanation + finding.authentication_explanation


def test_an_ike_transform_the_table_does_not_list_is_unknown_and_not_named(ike_by_level, monkeypatch):
    engine = ike_by_level.at("NC")
    # 192 bits: the made-up table lists this transform at 128 and at 256 only.
    assert engine.ipsec_listed_as("encryption", "ENCR_AES_GCM_16", 192) is None
    assert engine.classify_ipsec("encryption", "ENCR_AES_GCM_16", 192) == engine.unknown_class
    finding = _probed(monkeypatch, ike_by_level, "ipsec", _ike(bits=192), "NC")
    assert _named(finding, IKE_FINDING) == []


def test_the_name_of_an_ike_transform_is_the_one_the_table_lists(ike_by_level):
    engine = ike_by_level.at("NC")
    assert engine.ipsec_listed_as("encryption", "encr_aes_gcm_16", 128) == "ENCR_AES_GCM_16_128"
    assert engine.ipsec_listed_as("dh_groups", "modp_2048") == "MODP_2048"
    assert engine.ipsec_listed_as("dh_groups", None) is None
    # The base table lists the transform without a key length, so that is its name there.
    assert ike_by_level.ipsec_listed_as("encryption", "ENCR_AES_GCM_16", 128) == "ENCR_AES_GCM_16"


def test_a_profile_with_no_reference_shows_the_bare_ike_finding(rules_copy, monkeypatch):
    path = rules_copy / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("\nlevels:\n") == 1
    made_up = LEVEL_IKE_TRANSFORMS.replace('    controls:\n      "ipsec_transform_not_accepted": "MADE-UP-7"\n', "")
    assert "MADE-UP-7" not in made_up
    text = text.replace("\nlevels:\n", "\n" + made_up)
    text, removed = re.subn(r'\n  "ipsec_transform_not_accepted": "[^"\n]*"\n', "\n", text)
    assert removed == 1
    path.write_text(text, encoding="utf-8")

    finding = _probed(monkeypatch, RuleEngine("asd_ism"), "ipsec", _ike(group="MODP_2048"), "NC")
    assert _named(finding, IKE_FINDING) == ["ipsec_transform_not_accepted: MODP_2048"]


def test_the_ism_names_a_rejected_ike_transform(monkeypatch):
    engine = RuleEngine("asd_ism")
    weak = _probed(monkeypatch, engine, "ipsec", _ike(group="MODP_1024"))
    assert _named(weak, IKE_FINDING) == ["ipsec_transform_not_accepted (ISM-0471): MODP_1024"]
    # ISM-1759: a 2048-bit group is approved until 2030 below SECRET, and not at SECRET.
    assert _named(_probed(monkeypatch, engine, "ipsec", _ike(group="MODP_2048")), IKE_FINDING) == []
    secret = _probed(monkeypatch, engine, "ipsec", _ike(group="MODP_2048"), "S")
    assert _named(secret, IKE_FINDING) == ["ipsec_transform_not_accepted (ISM-0471): MODP_2048"]


# --------------------------------------------------------------------------------------
# Unknown must not read as good: three places a report now says what it did not see
# --------------------------------------------------------------------------------------

CERTIFICATE_NOTE = "certificate (not observed: no certificate was read)"


def _tls_without_certificate(engine, group: str = "secp384r1", **changes):
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    fields = {
        "tls_version": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384", "negotiated_group": group,
        "pq_status": "not_supported",
    }
    fields.update(changes)
    finding = HostFinding(target=Target(hostname="x.example"), service="tls", **fields)
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    return finding


def test_a_tls_host_whose_certificate_was_not_read_keeps_its_band_and_says_so():
    engine = RuleEngine("asd_ism")
    with_chain = _chain(engine, None, *_full_chain())
    without = _tls_without_certificate(engine)
    # The band comes from the handshake, and both rows had the same one.
    assert without.readiness_band is not None and without.readiness_band == with_chain.readiness_band
    assert without.confidentiality_score == with_chain.confidentiality_score
    # Nothing about the certificate was judged, and the row says so.
    assert without.authentication_score is None
    assert CERTIFICATE_NOTE in without.rule_findings
    assert _named(with_chain, "certificate (not observed") == []


def test_the_certificate_line_is_only_for_a_handshake_that_was_measured():
    engine = RuleEngine("asd_ism")
    # No TLS on offer: there is no certificate to read, and the row says why already.
    refused = _tls_without_certificate(
        engine, group="unknown", tls_version=None, cipher_suite=None, pq_status="not_determinable",
        validation_failures=["no_tls_offered"],
    )
    assert _named(refused, "certificate (not observed") == []
    # Not measured at all: no band, and no second line saying the same.
    unreached = _tls_without_certificate(engine, group="unknown", tls_version=None, cipher_suite=None, pq_status="not_determinable")
    assert unreached.readiness_band is None
    assert _named(unreached, "certificate (not observed") == []


def test_an_obsolete_tls_host_says_its_certificate_was_not_read():
    engine = RuleEngine("asd_ism")
    old = _tls_without_certificate(
        engine, group="rsa_kx", tls_version=None, cipher_suite="TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        obsolete_tls_only=True, max_supported_tls="TLSv1", validation_failures=["obsolete_cipher"],
    )
    assert CERTIFICATE_NOTE in old.rule_findings


def test_the_certificate_line_adds_no_points_and_carries_the_profiles_reference(rules_copy):
    _rewrite(rules_copy / "asd_ism.yaml", '\ncontrols:\n', '\ncontrols:\n  "certificate": "MADE-UP-9"\n')
    finding = _tls_without_certificate(RuleEngine("asd_ism"))
    assert "certificate (MADE-UP-9) (not observed: no certificate was read)" in finding.rule_findings
    assert "certificate" not in finding.confidentiality_explanation
    assert finding.authentication_explanation == "No certificates collected."


IKE_NOTE = "ike_peer_authentication (not observed: it needs credentials)"


def test_an_ike_row_says_peer_authentication_was_not_observed_and_has_no_score_for_it(monkeypatch):
    engine = RuleEngine("asd_ism")
    finding = _probed(monkeypatch, engine, "ipsec", _ike())
    assert IKE_NOTE in finding.rule_findings
    # No number: the integrity transform's weight used to stand here, and a 0 read as
    # "authentication meets the profile".
    assert finding.authentication_score is None
    assert finding.authentication_explanation.startswith(
        "Not measured (peer authentication is settled in IKE_AUTH, which needs credentials)."
    )
    integrity_class = finding.algorithms["mac"][0]["classification"]
    assert f"-> {integrity_class} (ISM-0998), not scored" in finding.authentication_explanation
    # The band never read the number: this gateway is band 2 as before.
    assert finding.readiness_band == 2


def test_an_ike_gateway_that_did_not_answer_gets_no_peer_authentication_line(monkeypatch):
    from pqc_scan.ike_probe import IKEObservation

    silent = _probed(monkeypatch, RuleEngine("asd_ism"), "ipsec", IKEObservation(responded=False))
    assert _named(silent, "ike_peer_authentication") == []
    assert silent.readiness_band is None


def test_a_domain_row_is_named_after_the_checks_that_run():
    every = profile.domain_row_words(None)
    assert (every.label, every.lower, every.checked) == ("Email/web/DNS/ECH", "email/web/DNS/ECH", "email, web and DNS controls")
    ism = profile.domain_row_words([k for k, v in RuleEngine("asd_ism").rules["checks"].items() if v == "on"])
    assert ism.label == "Email/web/DNS"
    ncs2 = profile.domain_row_words([k for k, v in RuleEngine("nca_ncs2").rules["checks"].items() if v == "on"])
    assert ncs2.label == "HSTS, DNSSEC, ECH"
    only_web = profile.domain_row_words(["domain.hsts", "tls.version"])
    assert (only_web.label, only_web.lower, only_web.checked) == ("HSTS", "HSTS", "HSTS")
    assert only_web.legend == "domain row, no PQ verdict"
    two = profile.domain_row_words(["domain.spf", "domain.dmarc"])
    assert two.label == "SPF, DMARC" and two.lower == "SPF, DMARC"
    # One check from each of two groups is named by the checks, not the groups: a pass on SPF
    # is not a pass on email.
    assert profile.domain_row_words(["domain.spf", "domain.hsts"]).label == "SPF, HSTS"
    assert profile.domain_row_words(["domain.spf", "domain.dmarc", "domain.hsts"]).label == "Email/web"
    # One check from each of two groups: named by the checks, so HSTS and DNSSEC are not
    # worded as the web and DNS as a whole. This is NCS-2's row.
    hsts_dnssec = profile.domain_row_words(["domain.hsts", "domain.dnssec"])
    assert (hsts_dnssec.label, hsts_dnssec.checked) == ("HSTS, DNSSEC", "HSTS, DNSSEC")
    assert hsts_dnssec.legend == "domain row, no PQ verdict"
    assert profile.domain_row_words(["domain.spf", "domain.dmarc", "domain.dnssec"]).label == "Email/DNS"


def test_every_domain_check_has_a_group_and_a_name():
    from pqc_scan import schema

    words = profile.common()["domain_rows"]
    grouped = [check for checks in words["groups"].values() for check in checks]
    domain_checks = [check for check in schema.CHECKS if check.startswith("domain.")]
    assert sorted(grouped) == sorted(domain_checks) and len(set(grouped)) == len(grouped)
    assert sorted(words["names"]) == sorted(domain_checks)


def _domain_finding(failures: list[str] | None = None):
    from pqc_scan.models import HostFinding

    return HostFinding(
        target=Target(hostname="example.org", port=0, protocol="domain"), service="domain",
        pq_readiness="not_applicable", authentication_score=20 if failures else 0,
        validation_failures=list(failures or []),
    )


def test_reports_name_a_domain_row_by_what_the_profile_checks(rules_copy, capsys):
    from pqc_scan.reporters import Reporter

    # The ISM runs the email checks, the web check and DNSSEC: the row is "Email/web/DNS".
    ism = Reporter([_domain_finding()], {}, "asd_ism", engine=RuleEngine("asd_ism"))
    assert ism._verdict(_domain_finding())[:2] == ("Email/web/DNS", "Email/web/DNS ok")
    assert ism._email_web_result(_domain_finding())[0] == "email/web/DNS ok"

    # A standard with no email rules: the row is named for the one check that ran.
    _switch(rules_copy, "domain.spf", "domain.dmarc", "domain.dkim", "domain.mta_sts", "domain.dnssec",
            to="not_in_standard")
    engine = RuleEngine("asd_ism")
    reporter = Reporter([_domain_finding(), _domain_finding(["hsts_absent"])], {}, "asd_ism", engine=engine, simple=True)
    assert reporter._verdict(_domain_finding())[:2] == ("HSTS", "HSTS ok")
    assert reporter._verdict(_domain_finding(["hsts_absent"]))[:2] == ("HSTS", "HSTS: 1 issue")
    assert reporter._email_web_result(_domain_finding())[0] == "HSTS ok"
    assert reporter.readiness_style["not_applicable"][0] == "HSTS"
    assert reporter.readiness_html["not_applicable"][0] == "HSTS only"
    assert reporter.verdict_order[-2:] == ("HSTS", "Not measured")
    reporter.write_terminal()
    plain = capsys.readouterr().out
    assert "HSTS ok" in plain and "HSTS: 1 issue" in plain and "(HSTS)" in plain
    assert "mail" not in plain.lower()
    context = reporter._html_context()
    assert context["summary"]["domain_name"] == "HSTS" and context["summary"]["domain_checked"] == "HSTS"
    assert {row["readiness_label"] for row in context["rows"]} == {"HSTS ok", "HSTS 1 issue"}


VALIDATION_NOTE = "certificate_validation (not observed: the connection that checks the certificate failed)"


def _chain_not_validated(engine, why: str | None, level: str | None = None):
    """The full chain of _full_chain, read from the server, with or without an answer from
    the connection that validates it."""
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    certificates = _full_chain()
    by_print = {certificate.fingerprint_sha256: certificate for certificate in certificates}
    finding = HostFinding(
        target=Target(hostname="x.example", classification=level), service="tls", tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1", pq_status="not_supported",
        certificate_fingerprints=list(by_print),
        observations={"certificate_validation_not_observed": why} if why else {},
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, by_print, engine)
    scorer.assign_readiness_band(finding)
    return finding


def test_a_certificate_that_was_not_validated_says_so_and_adds_no_points():
    engine = RuleEngine("asd_ism")
    validated = _chain_not_validated(engine, None)
    unchecked = _chain_not_validated(engine, "failed")
    assert VALIDATION_NOTE in unchecked.rule_findings
    assert _named(validated, "certificate_validation") == []
    line = "certificate validation not observed (the connection that checks the certificate failed): this score leaves validation out"
    assert line in unchecked.authentication_explanation and line not in validated.authentication_explanation
    # No points and no band change: everything else about the row is the same.
    assert unchecked.authentication_score == validated.authentication_score
    assert unchecked.confidentiality_score == validated.confidentiality_score
    assert unchecked.readiness_band == validated.readiness_band


def test_the_validation_line_names_a_timeout_and_takes_the_profiles_reference(rules_copy):
    _rewrite(rules_copy / "asd_ism.yaml", '\ncontrols:\n', '\ncontrols:\n  "certificate_validation": "MADE-UP-11"\n')
    finding = _chain_not_validated(RuleEngine("asd_ism"), "timed_out")
    assert _named(finding, "certificate_validation") == [
        "certificate_validation (MADE-UP-11) (not observed: the connection that checks the certificate timed out)"
    ]


# --------------------------------------------------------------------------------------
# One name for each kind of key
# --------------------------------------------------------------------------------------

# A certificate whose key is marked RSASSA-PSS (OpenSSL prints rsassaPss), self-signed with
# RSASSA-PSS. Made with: openssl req -x509 -newkey rsa-pss -pkeyopt rsa_keygen_bits:2048.
RSA_PSS_CERTIFICATE = """\
-----BEGIN CERTIFICATE-----
MIIDdTCCAiigAwIBAgIUB8zGgT0NPG8Hac5UD7iSdXx4b+AwQgYJKoZIhvcNAQEK
MDWgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEF
AKIEAgIA3jAWMRQwEgYDVQQDDAtwc3MuZXhhbXBsZTAeFw0yNjEyMTUyMTA0NTZa
Fw0yNjEyMTcyMTA0NTZaMBYxFDASBgNVBAMMC3Bzcy5leGFtcGxlMIIBIDALBgkq
hkiG9w0BAQoDggEPADCCAQoCggEBAMYexjsWDsqpDkCWQ7emxb3U9j4rmxYojrFT
Wg04s4HaHgF9BxtfApdUapOSQZ7sLeivNZafCB5jeY21B4JsTBdBGOd7lkQM6WCq
TFddXpeZiDtDMGesU45ObopwMajNY4ucshqW/Yb0R/btxbSZFMjVpDiN3CbsIpJT
Ny3aH44SMWBlcH4877yT+tKoF6oT/cshVt70yhd9czxUwwV8MVHOgx0IkBjgPw5U
Y0l7MFwRGwVb4XmFLjy1r3Wx1/qRNqtHzq1go9HUtBcXYKW37MRcHQk4VroH2Nvw
2p9Q2NxIzipBcwrFgeRLXJ10M/3YwuLvXf6y0O5tXthaVCRaERECAwEAAaNTMFEw
HQYDVR0OBBYEFJgA1ZmT0q0nVoqSWfP3OkqOKtuWMB8GA1UdIwQYMBaAFJgA1ZmT
0q0nVoqSWfP3OkqOKtuWMA8GA1UdEwEB/wQFMAMBAf8wQgYJKoZIhvcNAQEKMDWg
DzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEFAKIE
AgIA3gOCAQEAWUqmGl5Hm60YAvOY8ocMp22na/XuqvBXmYYOPtAJ6zOhsrufy0wT
VIkxs/K+YNfRmF+C9t9tUJ+XFOVl7V47i9PzmOcYSB2AHBLY13zHPNZwVOlfrTvl
vZv8esbrtVz4gelUOcXDm4NTCOyRicf/HLWD9iXLXhRRdCW5igwvcILiVLamtAoB
CmpscSgoVXF+yrV6lSjNf5M6PhfWGyodu9LdMByD0WzeYX0ci4WrYWmXXsL9BlUZ
rDpPRIyeNpqo34B3dFEZhRj6wQL/xxBLpQBcwy2ZYsUPSDvkoewN32fpQA7D5NPk
wZZFIU8hjJG8LgjukjMbTkZ7MEaaniZzQA==
-----END CERTIFICATE-----
"""

RSA_SPELLINGS = ("RSA", "rsa", "rsaEncryption", "RSAENCRYPTION", " rsaEncryption ", "rsassaPss", "RSASSA-PSS")


@pytest.mark.parametrize("name", profile.available_profiles())
def test_an_rsa_key_is_rsa_however_it_is_spelled(name, caplog):
    """The defect: OpenSSL's name for an RSA key, rsaEncryption, is in no profile's
    public_key_algorithms, so the key was classed as unknown, with a warning. Nothing a scan
    reads spells it that way, but the offline checks' sample did. Every spelling of a kind of
    key now goes by the one name the profiles use, from common.yaml."""
    engine = RuleEngine(name)
    as_rsa = engine.classify_public_key("RSA")
    assert as_rsa != engine.unknown_class
    with caplog.at_level(logging.WARNING, logger="pqc_scan.parsers"):
        for spelling in RSA_SPELLINGS:
            assert engine.classify_public_key(spelling) == as_rsa, spelling
            assert engine.minimum_key_bits(spelling, "leaf") == engine.minimum_key_bits("RSA", "leaf"), spelling
        assert engine.classify_public_key("id-ecPublicKey") == engine.classify_public_key("ECDSA")
        assert engine.classify_public_key("dsaEncryption") == engine.classify_public_key("DSA")
    assert "Unrecognised" not in caplog.text


def test_a_key_type_no_profile_knows_is_still_unknown_and_says_so(caplog):
    # The aliases name known kinds of key. They must not turn a real unknown into a pass.
    engine = RuleEngine("asd_ism")
    with caplog.at_level(logging.WARNING, logger="pqc_scan.parsers"):
        assert engine.classify_public_key("made-up-key") == engine.unknown_class
    assert "Unrecognised public key algorithm: 'made-up-key'" in caplog.text


def _scored_with_key(name: str, algorithm: str, bits: int | None, signed_with: str = "sha384WithRSAEncryption"):
    from pqc_scan.models import CertificateData, HostFinding
    from pqc_scan.scoring import Scorer

    engine = RuleEngine(name)
    certificate = CertificateData(
        subject_cn="leaf.example", issuer="CN=ca.example", sans=["leaf.example"],
        not_before=datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
        not_after=datetime.datetime(2026, 7, 1, tzinfo=datetime.UTC),
        pub_key_algo=algorithm, pub_key_size=bits, pub_key_curve=None,
        sig_algo=signed_with, sig_hash="sha384" if "sha384" in signed_with else None, is_self_signed=False,
        fingerprint_sha256="cd" * 32,
        pub_key_classification=engine.classify_public_key(algorithm),
        sig_classification=engine.classify_signature(signed_with),
    )
    finding = HostFinding(
        target=Target(hostname="leaf.example"), service="tls",
        tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
        pq_status="not_supported", certificate_fingerprints=[certificate.fingerprint_sha256],
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {certificate.fingerprint_sha256: certificate}, engine)
    scorer.assign_readiness_band(finding)
    return engine, finding


@pytest.mark.parametrize("name", profile.available_profiles())
@pytest.mark.parametrize("bits", [1024, 4096])
def test_a_certificate_scores_the_same_under_either_name_for_its_rsa_key(name, bits):
    """Leaf key type, key size and band: the result must not depend on which name the key
    arrived under."""
    engine, plain = _scored_with_key(name, "RSA", bits)
    _, other = _scored_with_key(name, "rsaEncryption", bits)

    def same_words(text):
        return str(text).replace("rsaEncryption", "RSA")

    assert other.authentication_score == plain.authentication_score
    assert other.confidentiality_score == plain.confidentiality_score
    assert other.readiness_band == plain.readiness_band
    assert [same_words(item) for item in other.rule_findings] == [same_words(item) for item in plain.rule_findings]
    assert same_words(other.authentication_explanation) == same_words(plain.authentication_explanation)
    assert engine.unknown_class not in str(other.authentication_explanation)
    if bits < engine.minimum_key_bits("RSA", "leaf"):
        assert "key_size_below_minimum" in str(other.authentication_explanation)


@pytest.mark.parametrize("name", profile.available_profiles())
def test_a_real_rsa_pss_certificate_is_read_as_an_rsa_key(name):
    """What a scan does: the certificate parser names the key by its type, so an RSASSA-PSS
    key comes out as RSA and is classed as RSA."""
    from pqc_scan.parsers import parse_certificate_pem

    engine = RuleEngine(name)
    certificate = parse_certificate_pem(RSA_PSS_CERTIFICATE, engine)
    assert (certificate.pub_key_algo, certificate.pub_key_size) == ("RSA", 2048)
    assert certificate.pub_key_classification == engine.classify_public_key("RSA") != engine.unknown_class


@pytest.mark.parametrize("name", profile.available_profiles())
def test_the_offline_checks_sample_uses_names_the_profile_knows(name, caplog):
    from pqc_scan import checks

    engine = RuleEngine(name)
    with caplog.at_level(logging.WARNING):
        _, certificates = checks._sample(name)
    assert "Unrecognised" not in caplog.text
    for certificate in certificates.values():
        assert engine.classify_public_key(certificate.pub_key_algo) != engine.unknown_class


def test_the_note_on_the_key_exchange_step_is_a_word_in_common_yaml(rules_copy, monkeypatch, capsys):
    """The words beside the key exchange step of a band 4 row are data, like every label."""
    from pqc_scan.models import HostFinding
    from pqc_scan.reporters import Reporter

    assert profile.key_exchange_note() == "depends on client support"
    _rewrite(rules_copy / "common.yaml", 'key_exchange_note: "depends on client support"', 'key_exchange_note: "made-up note"')
    profile.common.cache_clear()
    monkeypatch.setenv("COLUMNS", "200")
    finding = HostFinding(
        target=Target(hostname="pq.example", port=443), service="tls", tls_version="TLSv1.3",
        negotiated_group="X25519MLKEM768", confidentiality_score=20, authentication_score=40,
        readiness_band=4, readiness_band_name="PQ in use",
    )
    finding.pq_readiness = "hybrid_transitional"
    Reporter([finding], {}, "asd_ism", engine=RuleEngine("asd_ism"), simple=True).write_terminal()
    text = " ".join(capsys.readouterr().out.split())
    assert "(made-up note)." in text and "depends on client support" not in text


def test_a_new_profile_gets_a_sarif_category_with_no_code_change(rules_copy):
    """The category is the profile's own name. The profiles that carry none are a list in
    common.yaml, and a profile comes off it by an edit there."""
    text = (rules_copy / "asd_ism.yaml").read_text(encoding="utf-8")
    (rules_copy / "second.yaml").write_text(text.replace('name: "asd_ism"', 'name: "second"'), encoding="utf-8")
    assert profile.sarif_category("second") == "pqscan/second/"
    assert profile.sarif_category("asd_ism") is None
    _rewrite(rules_copy / "common.yaml", 'no_category: ["asd_ism"]', "no_category: []")
    profile.common.cache_clear()
    assert profile.sarif_category("asd_ism") == "pqscan/asd_ism/"


# --------------------------------------------------------------------------------------
# A leaf key the profile has no position on
# --------------------------------------------------------------------------------------

def test_an_ml_dsa_key_read_without_its_parameter_set_is_not_judged():
    """The defect: under the ISM the bare family name is the unknown class. Signed by an
    approved CA, such a leaf was charged 30 points for "REVIEW" and listed no finding: bad by
    the number, good by the findings, and neither was known. ML-DSA-44, -65 and -87 are three
    different answers."""
    engine, unread = _scored_with_key("asd_ism", "ML-DSA", None, signed_with="ML-DSA-87")
    _, approved = _scored_with_key("asd_ism", "ML-DSA-87", None, signed_with="ML-DSA-87")
    _, rejected = _scored_with_key("asd_ism", "ML-DSA-44", None, signed_with="ML-DSA-87")

    assert sorted(engine.key_family_members("ML-DSA")) == ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    assert engine.key_family_members("RSA") == [] and engine.key_family_members(None) == []
    note = "leaf_key_type (ISM-0471) (not observed: ML-DSA key of leaf.example, its parameter set was not read)"
    assert unread.rule_findings.count(note) == 1
    # No number at all. A score without the key in it would be the same as the approved
    # set's, and a low number reads as "meets the profile".
    assert approved.authentication_score is not None
    assert unread.authentication_score is None
    assert unread.authentication_explanation == (
        "Not measured (leaf key type: ML-DSA key of leaf.example, its parameter set was not read)."
    )
    # The band is kept, as for a certificate that was not read.
    assert unread.readiness_band == approved.readiness_band
    assert unread.confidentiality_score == approved.confidentiality_score
    # A parameter set that was read is judged as always.
    assert any(item.startswith("certificate_key_not_accepted") for item in rejected.rule_findings)
    assert rejected.authentication_score is not None and rejected.authentication_score > 0


@pytest.mark.parametrize("name", profile.available_profiles())
def test_a_key_type_the_profile_does_not_list_is_not_judged_and_says_so(name):
    engine, finding = _scored_with_key(name, "made-up-key", None)
    _, listed = _scored_with_key(name, "RSA", 4096)
    assert engine.classify_public_key("made-up-key") == engine.unknown_class
    notes = [item for item in finding.rule_findings if item.startswith("leaf_key_type")]
    assert len(notes) == 1
    assert notes[0].endswith("(not observed: made-up-key key of leaf.example, this profile does not list that key type)")
    assert finding.authentication_score is None
    assert finding.authentication_explanation == (
        "Not measured (leaf key type: made-up-key key of leaf.example, this profile does not list that key type)."
    )
    # The handshake was measured, so the row keeps a confidentiality score and a band.
    assert finding.confidentiality_score == listed.confidentiality_score
    assert finding.readiness_band is not None
    # A key type the profile lists is scored as always.
    assert listed.authentication_score is not None


# --------------------------------------------------------------------------------------
# The breach gate and the certificate (--fail-on-breach)
# --------------------------------------------------------------------------------------

from pqc_scan.collectors import VALIDATION_FINDINGS  # noqa: E402

# Each verdict as the collector or the scorer writes it. `verify_error` carries OpenSSL's text.
VERDICTS = [
    name if name != "verify_error" else "verify_error:unable to get local issuer certificate"
    for name in VALIDATION_FINDINGS
]


def _validated(verdicts: list[str], *certificates, version: str = "TLSv1.3"):
    """A TLS endpoint with a chain that was read, and what validation said about it. The
    scorer that judged it comes back with it, for the gate."""
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    engine = RuleEngine("asd_ism")
    by_print = {certificate.fingerprint_sha256: certificate for certificate in certificates or _full_chain()}
    finding = HostFinding(
        target=Target(hostname="x.example"), service="tls", tls_version=version,
        cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1", pq_status="not_supported",
        certificate_fingerprints=list(by_print), validation_failures=list(verdicts),
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, by_print, engine)
    scorer.assign_readiness_band(finding)
    scorer.list_validation_failures(finding)
    return finding, scorer


def test_a_valid_chain_passes_the_breach_gate_and_is_not_named():
    from pqc_scan import cli

    finding, scorer = _validated([])
    assert finding.readiness_band == 2
    assert scorer.breaches(finding) == []
    assert cli._policy_failures([finding], None, None, False, None, scorer.breaches) == []
    assert cli._certificate_not_judged([finding], scorer) == []


@pytest.mark.parametrize("verdict", VERDICTS)
def test_every_verdict_of_certificate_validation_is_a_breach(verdict):
    """Expired, issued for another host, not trusted, self-signed and the rest. No band rule
    names them, so the band stays where it was, and the gate fails the endpoint."""
    from pqc_scan import cli

    valid, _ = _validated([])
    finding, scorer = _validated([verdict])
    assert finding.readiness_band == valid.readiness_band == 2
    assert scorer.breaches(finding) == [verdict]
    assert cli._policy_failures([finding], None, None, False, None, scorer.breaches) == [
        f"x.example:443: breach: {verdict}"
    ]
    # The band gate cannot see it.
    assert cli._policy_failures([finding], None, None, False, 2) == []


def test_the_verdicts_tested_are_the_ones_validation_can_give():
    assert len(VERDICTS) == len(VALIDATION_FINDINGS) == 8
    assert {"expired", "not_yet_valid", "hostname_mismatch", "untrusted_root", "self_signed",
            "incomplete_chain_or_unknown_issuer", "incomplete_chain"} <= set(VERDICTS)


def test_two_verdicts_are_both_named():
    finding, scorer = _validated(["expired", "hostname_mismatch"])
    assert scorer.breaches(finding) == ["expired", "hostname_mismatch"]


@pytest.mark.parametrize(("signs_itself", "verdict"), [(True, "self_signed"), (False, "incomplete_chain")])
def test_a_lone_certificate_is_a_breach_under_the_name_the_scorer_gives_it(signs_itself, verdict):
    # No verdict from the validating connection here: the scorer reads it off the chain.
    finding, scorer = _validated([], _cert("leaf", root=signs_itself))
    assert verdict in finding.validation_failures
    assert verdict in scorer.breaches(finding)


@pytest.mark.parametrize("why", ["timed_out", "failed"])
def test_a_certificate_that_was_not_validated_is_not_a_breach_and_is_named(why):
    """Unknown is never a breach. It is not a valid certificate either, so the run says the
    gate did not judge it."""
    from pqc_scan import cli
    from pqc_scan.scoring import Scorer

    engine = RuleEngine("asd_ism")
    finding = _chain_not_validated(engine, why)
    scorer = Scorer(engine)
    assert any(item.startswith("certificate_validation") and "(not observed" in item for item in finding.rule_findings)
    assert scorer.breaches(finding) == []
    assert cli._policy_failures([finding], None, None, False, None, scorer.breaches) == []
    assert cli._certificate_not_judged([finding], scorer) == ["x.example:443"]


def _no_certificate_read(version: str):
    from pqc_scan.models import HostFinding
    from pqc_scan.scoring import Scorer

    engine = RuleEngine("asd_ism")
    finding = HostFinding(
        target=Target(hostname="x.example"), service="tls", tls_version=version,
        cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1", pq_status="not_supported",
    )
    scorer = Scorer(engine)
    scorer.calculate_scores(finding, {}, engine)
    scorer.assign_readiness_band(finding)
    scorer.list_validation_failures(finding)
    return finding, scorer


def test_a_certificate_that_was_not_read_is_not_a_breach_and_is_named():
    from pqc_scan import cli

    finding, scorer = _no_certificate_read("TLSv1.3")
    assert "certificate (not observed: no certificate was read)" in finding.rule_findings
    assert finding.readiness_band == 2
    assert scorer.breaches(finding) == []
    assert cli._certificate_not_judged([finding], scorer) == ["x.example:443"]


def test_an_endpoint_that_fails_the_gate_for_another_reason_is_not_also_named():
    from pqc_scan import cli

    # TLS 1.2 is a breach under the ISM. The run stops on it, so the line would add nothing.
    finding, scorer = _no_certificate_read("TLSv1.2")
    assert "certificate (not observed: no certificate was read)" in finding.rule_findings
    assert scorer.breaches(finding) and scorer.certificate_not_judged(finding)
    assert cli._certificate_not_judged([finding], scorer) == []


def test_only_a_certificate_line_counts_as_a_certificate_not_judged(monkeypatch):
    # Every IKE row says peer authentication was not observed. That is not a certificate
    # the gate could have judged, so the row is not named for it.
    from pqc_scan.scoring import Scorer

    engine = RuleEngine("asd_ism")
    finding = _probed(monkeypatch, engine, "ipsec", _ike_choosing("ECP_384"))
    assert any("(not observed" in item for item in finding.rule_findings)
    assert not Scorer(engine).certificate_not_judged(finding)


def test_the_spec_names_every_table_class_findings_can_use():
    text = (Path(__file__).parent.parent / "docs" / "profile-spec.md").read_text(encoding="utf-8")
    listed = text[text.index("  - Tables: `key_exchange_groups`"):]
    listed = listed[:listed.index("Any other name stops the load")]
    assert tuple(re.findall(r"`([a-z_.]+)`", listed)) == schema.CLASS_FINDING_TABLES
