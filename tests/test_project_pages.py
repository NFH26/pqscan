"""What GitHub and PyPI show: the README, the package summary and the bug report form.

Each names every installed standard, so a profile added later is not left out of the first
thing a reader sees, and the numbers in them are the ones the coverage page gives.
"""
import re
import tomllib
from pathlib import Path

import yaml

from pqc_scan.parsers import RuleEngine
from pqc_scan.profile import available_profiles

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _titles() -> dict[str, str]:
    return {name: RuleEngine(name).rules["profile"]["title"] for name in available_profiles()}


def test_the_readme_opening_line_names_every_standard():
    opening = README.split("\n\n")[1]
    assert opening.startswith("**")
    for title in _titles().values():
        assert title in " ".join(opening.split()), title


def test_the_pypi_summary_names_every_standard():
    summary = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["description"]
    for title in _titles().values():
        assert title in summary, title


def test_the_readme_control_count_is_the_coverage_pages():
    measured = (ROOT / "docs" / "ism-coverage.md").read_text(encoding="utf-8").split("## Measured")[1].split("\n## ")[0]
    controls = set()
    for cell in re.findall(r"^\|([^|]+)\|", measured, flags=re.MULTILINE):
        controls |= set(re.findall(r"ISM-\d{4}", cell))
    stated = re.search(r"(\d+) controls across TLS, SSH, IPsec, email and\s+certificates", README)
    assert stated, "the README no longer says how many controls it maps"
    assert int(stated.group(1)) == len(controls)


def test_the_readme_names_the_ci_gate():
    assert "--fail-on-breach" in README.split("## Common commands")[1].split("\n## ")[0]
    assert "beta" not in README.lower()


def test_the_bug_report_asks_for_version_profile_command_and_output():
    form = yaml.safe_load((ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml").read_text(encoding="utf-8"))
    fields = {block.get("id"): block for block in form["body"]}
    for field in ("version", "profile", "command", "output"):
        assert fields[field]["validations"]["required"] is True, field
    options = fields["profile"]["attributes"]["options"]
    for name, title in _titles().items():
        assert f"{name} ({title})" in options
