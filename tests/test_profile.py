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
