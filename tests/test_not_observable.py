"""A profile's top-level `not_observable` block (R10, docs/profile-spec.md section 4.7).

Requirements of the standard that no scan can see are listed in the reports beside the checks
not assessed, each with the reason, so an absent requirement is explained and never read as
met. The block also feeds the profile's coverage page, so each entry must be named there.
"""
from pathlib import Path

import pytest

from pqc_scan.exporters import write_markdown
from pqc_scan.parsers import RuleEngine
from pqc_scan.profile import available_profiles
from pqc_scan.reporters import Reporter

ROOT = Path(__file__).resolve().parent.parent


def test_the_ncs2_block_loads_with_its_entries():
    # NCS2-6-2 by subsection: NCS2-6-2-2-1, NCS2-6-2-2-3, NCS2-6-2-3-4, NCS2-6-2-3-6 and
    # NCS2-6-2-6 can be seen from outside, so they are not here (Review, 2026-12-18).
    entries = RuleEngine("nca_ncs2").not_observable()
    assert [ref for ref, _ in entries] == [
        "NCS2-2-4-1-7", "NCS2-4-4-2", "NCS2-4-4-3", "NCS2-6-1",
        "NCS2-6-2-1", "NCS2-6-2-2-2", "NCS2-6-2-3-1", "NCS2-6-2-3-2", "NCS2-6-2-3-3", "NCS2-6-2-3-5",
        "NCS2-6-2-4", "NCS2-6-2-5", "NCS2-6-2-7", "NCS2-6-2-8", "NCS2-6-2-9", "NCS2-6-2-10",
        "NCS2-7-1", "NCS2-7-2",
    ]
    assert all(why for _, why in entries)


OBSERVABLE = ["NCS2-6-2", "NCS2-6-2-2-1", "NCS2-6-2-2-3", "NCS2-6-2-3-4", "NCS2-6-2-3-6", "NCS2-6-2-6"]


@pytest.mark.parametrize("ref", OBSERVABLE)
def test_a_section_a_scan_can_see_is_not_listed(ref):
    refs = [listed for listed, _ in RuleEngine("nca_ncs2").not_observable()]
    assert ref not in refs


@pytest.mark.parametrize("profile", available_profiles())
def test_every_entry_is_named_on_the_coverage_page(profile):
    engine = RuleEngine(profile)
    page = (ROOT / "docs" / engine.rules["profile"]["files"]["coverage"]).read_text(encoding="utf-8")
    for ref, _ in engine.not_observable():
        assert ref in page, f"{ref} is in not_observable but not on {engine.rules['profile']['files']['coverage']}"


def test_the_ipsec_block_is_not_the_top_level_one():
    # ipsec.not_observable stays with the IPsec rows; the reports list the top-level block only.
    ism = RuleEngine("asd_ism")
    assert ism.rules["ipsec"]["not_observable"]
    listed = {ref for ref, _ in ism.not_observable()}
    assert not listed & set(ism.rules["ipsec"]["not_observable"])


def test_the_markdown_summary_lists_each_entry(tmp_path):
    engine = RuleEngine("nca_ncs2")
    write_markdown(tmp_path / "summary.md", [], {}, engine, {"profile": "nca_ncs2"})
    text = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "Not observable from a network" in text
    for ref, why in engine.not_observable():
        assert f"- `{ref}`: {why}" in text


def test_the_html_report_lists_each_entry(tmp_path):
    engine = RuleEngine("nca_ncs2")
    Reporter([], {}, "nca_ncs2", engine=engine).write_html(str(tmp_path / "report.html"))
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "Not observable from a network" in html
    for ref, why in engine.not_observable():
        assert f"<li><b>{ref}</b>: {why}</li>" in html


def test_the_ism_block_lists_the_two_resolver_controls():
    entries = RuleEngine("asd_ism").not_observable()
    assert [ref for ref, _ in entries] == ["ISM-2232", "ISM-2233"]
    assert all("resolvers" in why for _, why in entries)


def test_a_profile_without_the_block_lists_nothing(tmp_path, monkeypatch):
    import shutil

    from pqc_scan import profile as rule_files

    rules = tmp_path / "rules"
    shutil.copytree(rule_files.RULES_DIR, rules, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(rule_files, "RULES_DIR", rules)
    rule_files.common.cache_clear()
    path = rules / "asd_ism.yaml"
    text = path.read_text(encoding="utf-8")
    start = text.index("\nnot_observable:\n")
    path.write_text(text[:start + 1], encoding="utf-8")
    try:
        engine = RuleEngine("asd_ism")
        assert engine.not_observable() == []
        write_markdown(tmp_path / "summary.md", [], {}, engine, {"profile": "asd_ism"})
        assert "Not observable from a network" not in (tmp_path / "summary.md").read_text(encoding="utf-8")
    finally:
        rule_files.common.cache_clear()


def test_a_reason_that_is_not_text_stops_the_load(tmp_path, monkeypatch):
    import shutil

    from pqc_scan import profile as rule_files

    rules = tmp_path / "rules"
    shutil.copytree(rule_files.RULES_DIR, rules, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(rule_files, "RULES_DIR", rules)
    rule_files.common.cache_clear()
    path = rules / "nca_ncs2.yaml"
    text = path.read_text(encoding="utf-8")
    old = '"NCS2-6-2-5": "Key storage is internal."'
    assert text.count(old) == 1
    path.write_text(text.replace(old, '"NCS2-6-2-5": 7'), encoding="utf-8")
    try:
        with pytest.raises(rule_files.ProfileError, match="not_observable"):
            RuleEngine("nca_ncs2")
    finally:
        rule_files.common.cache_clear()
