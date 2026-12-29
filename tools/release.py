#!/usr/bin/env python3
"""Release PQScan in one step: checks, changelog, commit, tag, push, then wait for PyPI.

    ./pqc release 0.7.1            an exact version
    ./pqc release minor            0.7.0 -> 0.8.0
    ./pqc release patch            0.7.0 -> 0.7.1, refused when the notes add something or
                                   change a result
    ./pqc release                  asks which version it is
    ./pqc release 0.7.1 --dry-run  show what would happen, change nothing
    ./pqc release 0.7.1 --skip-live  no network: skip the live self-test, and say so

The version is never guessed. With none given the script asks, and with nobody to ask it
stops. It used to take the next patch number by default, and the 0.7.0 code was published as
0.6.1 that way: the notes had an Added section and results that changed, and nothing
compared them with the number.

Pushing a v* tag is what publishes: the release workflow builds the package, uploads it to
PyPI and creates the GitHub release. The version comes from that tag, so there is no version
number to edit anywhere. What used to go wrong was everything around the tag: a forgotten
changelog entry, a tag pushed without main, a version typed by hand. This script does those
steps in order and refuses to start when something is off.

Before anything changes it checks: on main, nothing uncommitted, not behind GitHub, the tag
is new, the changelog says what changed, and the tests, lint and offline self-test pass.
Then it runs the live self-test of every installed profile: an endpoint that cannot be
reached is allowed, and any wrong case stops the release, named. A scoring change can break
a live case with no connection code changed, and 0.7.1 was published before CI's live job
had run.
Then it moves the [Unreleased] notes under the new version, commits, tags, and pushes main
and the tag together (atomic: both or neither). Finally it waits until PyPI serves the new
version, so "done" means installable, not just pushed.
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHANGELOG = ROOT / "CHANGELOG.md"
UNRELEASED = "## [Unreleased]"
VERSION = re.compile(r"^\d+\.\d+\.\d+$")


class Stop(Exception):
    """A precondition failed. The message says what to do about it."""


# --- pure helpers (tested in tests/test_release.py) ------------------------------------------

def next_version(current: str | None, bump: str) -> str:
    """The version to release. `bump` is patch, minor, major or an exact X.Y.Z."""
    if VERSION.match(bump):
        if current and _key(bump) <= _key(current):
            raise Stop(f"{bump} is not newer than the last release, {current}.")
        return bump
    if bump not in ("patch", "minor", "major"):
        raise Stop(f"Unknown version '{bump}'. Use patch, minor, major or a number like 0.6.0.")
    if current is None:
        raise Stop("No earlier release tag found. Give the first version, e.g. ./pqc release 0.1.0.")
    major, minor, patch = _key(current)
    if bump == "major":
        return f"{major + 1}.0.0"
    if bump == "minor":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def _key(version: str) -> tuple[int, int, int]:
    major, minor, patch = (int(part) for part in version.split("."))
    return major, minor, patch


# Headings in the notes that say a release is more than a patch: it adds something, or a
# result changes. Headings only, in the words this changelog uses: "Added", "New profile",
# "Rule profile" (a new rules version can change a score), "Results that change".
_MORE_THAN_A_PATCH = re.compile(
    r"^#{3,4} +(?:added\b|new profile\b|rule profile\b|rules\b|.*\bresults? (?:that )?changes?\b).*$",
    re.IGNORECASE | re.MULTILINE,
)


def more_than_a_patch(notes: str) -> list[str]:
    """The headings in the notes that say something was added or a result changes."""
    return [found.group(0).lstrip("#").strip() for found in _MORE_THAN_A_PATCH.finditer(notes)]


def patch_sized(current: str | None, version: str) -> bool:
    """True when `version` differs from the last release in its last number only."""
    return current is not None and _key(version)[:2] == _key(current)[:2]


def _choices(current: str | None) -> str:
    if current is None:
        return "There is no earlier release. Give the first version, e.g. 0.1.0."
    return (
        f"The last release is {current}.\n"
        f"  patch   {next_version(current, 'patch')}   fixes only\n"
        f"  minor   {next_version(current, 'minor')}   something was added, or a result changes\n"
        f"  major   {next_version(current, 'major')}"
    )


def choose_version(given: str | None, current: str | None, notes: str,
                   ask: Callable[[str], str] | None = None) -> str:
    """The version to release, from what was typed. Never a guess.

    With no version given, `ask` is asked, and with nobody to ask the release stops. The word
    `patch` is refused when the notes say the release is more than a patch. An exact number is
    taken as typed: typing it is a decision, and the caller says so where it looks like a
    patch number on notes that are more than one.
    """
    more = more_than_a_patch(notes)
    said = "The notes have: " + ", ".join(more) + ". That is more than a patch.\n" if more else ""
    example = next_version(current, "patch") if current else "0.1.0"
    if given is None:
        if ask is None:
            raise Stop(
                f"Say which version this is: the number is never guessed.\n{_choices(current)}\n{said}"
                f"Run it again with one of those words or an exact number, e.g. ./pqc release {example}"
            )
        given = ask(
            f"Which version is this? {_choices(current)}\n{said}"
            f"Type patch, minor, major or a number like {example}: "
        ).strip()
        if not given:
            raise Stop("No version given, so nothing was released.")
    if given == "patch" and more:
        would_be = f"{next_version(current, 'patch')}" if current else "a patch"
        raise Stop(
            f"`patch` would publish this as {would_be}, and the notes say it is more than a patch:\n"
            + "\n".join(f"  {heading}" for heading in more)
            + "\nGive the version yourself: `minor`, or the exact number you mean."
        )
    return next_version(current, given)


def unreleased_notes(changelog: str) -> str:
    """The text under ## [Unreleased], up to the next release heading."""
    if UNRELEASED not in changelog:
        return ""
    body = changelog.split(UNRELEASED, 1)[1]
    return re.split(r"^## \[", body, maxsplit=1, flags=re.MULTILINE)[0].strip()


def version_notes(changelog: str, version: str) -> str:
    """The notes under ## [version], up to the next version's heading: the body of the
    version's GitHub release. A "v" in front is allowed, so a tag name can be passed. A
    version with no heading, or with nothing under it, stops here: a release never goes out
    with an empty or a guessed body."""
    version = version.removeprefix("v")
    heading = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n", changelog, flags=re.MULTILINE)
    if heading is None:
        raise Stop(f"CHANGELOG.md has no '## [{version}]' heading, so there are no notes for its release.")
    body = re.split(r"^## \[", changelog[heading.end():], maxsplit=1, flags=re.MULTILINE)[0].strip()
    if not body:
        raise Stop(f"CHANGELOG.md has nothing under '## [{version}]', so there are no notes for its release.")
    return body


def stamp_changelog(changelog: str, version: str, date: str) -> str:
    """Move the [Unreleased] notes under a heading for `version`, and leave an empty
    [Unreleased] on top for the next round."""
    return changelog.replace(UNRELEASED + "\n", f"{UNRELEASED}\n\n## [{version}] - {date}\n", 1)


def github_slug(remote_url: str) -> str | None:
    """owner/repo from an https or ssh GitHub remote."""
    found = re.search(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?/?$", remote_url.strip())
    return found.group(1) if found else None


# --- git and the outside world -----------------------------------------------------------

def git(*args: str) -> str:
    result = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        raise Stop(f"git {' '.join(args)} failed:\n{(result.stderr or result.stdout).strip()}")
    return result.stdout.strip()


def last_release_tag() -> str | None:
    try:
        return git("describe", "--tags", "--abbrev=0", "--match", "v[0-9]*")
    except Stop:
        return None


def on_pypi(package: str, version: str) -> bool:
    url = f"https://pypi.org/pypi/{package}/{version}/json"
    try:
        with urllib.request.urlopen(url, timeout=15) as response:
            return json.load(response).get("info", {}).get("version") == version
    except (urllib.error.URLError, TimeoutError, ValueError):
        return False


def run_checks() -> None:
    steps = [
        ("tests", [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]),
        ("lint", [sys.executable, "-m", "ruff", "check", "."]),
        ("types", [sys.executable, "-m", "mypy", "pqc_scan/"]),
        ("offline self-test", [sys.executable, "-m", "pqc_scan.cli", "selftest", "--offline"]),
    ]
    for name, command in steps:
        print(f"  {name} ...", end=" ", flush=True)
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        if result.returncode != 0:
            print("FAILED")
            tail = "\n".join((result.stdout + result.stderr).strip().splitlines()[-25:])
            raise Stop(f"The {name} failed, so nothing was released.\n\n{tail}")
        print("ok")


# --- the live self-test --------------------------------------------------------------------

# One case of a live self-test: its name, the endpoint, PASS, FAIL, UNREACHABLE or LEFT OUT, and
# the detail.
LiveCase = tuple[str, str, str, str]


def _pqc_scan_importable() -> None:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))


def installed_profiles() -> list[str]:
    """Every profile this release ships. Each one's live cases are run."""
    _pqc_scan_importable()
    from pqc_scan.profile import available_profiles
    return available_profiles()


def live_cases(profile: str) -> list[LiveCase]:
    """Run one profile's live self-test here, the way `pqc selftest --profile <name>` does,
    and hand back every case with its full name. The terminal table cuts long names."""
    import asyncio
    import logging
    _pqc_scan_importable()
    from pqc_scan.parsers import RuleEngine
    from pqc_scan.selftest import load_cases, run_cases_with_findings
    logging.disable(logging.WARNING)
    try:
        results, _, _ = asyncio.run(run_cases_with_findings(load_cases(profile), engine=RuleEngine(profile)))
    finally:
        logging.disable(logging.NOTSET)
    return [(item.name, item.endpoint, item.status, item.detail) for item in results]


def live_floor() -> float:
    """The share of each profile's live cases that must be reached (common.yaml)."""
    _pqc_scan_importable()
    from pqc_scan.profile import live_selftest_min_reached
    return live_selftest_min_reached()


def _percent(share: float) -> str:
    return f"{share * 100:.1f}".rstrip("0").rstrip(".") + "%"


def run_live_selftest(profiles: list[str], run: Callable[[str], list[LiveCase]] = live_cases,
                      floor: float | None = None) -> None:
    """The live self-test of every profile, before anything is published.

    An endpoint that could not be reached is allowed: a public test server that is down, or
    that rate-limits us, is not a defect of the scanner. A wrong case is: the scanner
    disagreed with a known answer. Any one stops the release, with the case named. So does a
    run where too few cases were reached to show anything: the share that must be reached is
    `release.live_selftest_min_reached` in common.yaml. A profile with no case reaches none.
    A case left out because the resolver does not return the records it needs was not run: it
    counts neither way, and the share is of the cases that were run. The line says how many.
    A case on a server the self-test starts here reached no endpoint, so it is not in the share
    either, and the line gives it a count of its own. A wrong one stops the release like any other.
    """
    _pqc_scan_importable()
    from pqc_scan.selftest import is_local
    if floor is None:
        floor = live_floor()
    for profile in profiles:
        print(f"  live self-test, {profile} ...", end=" ", flush=True)
        try:
            results = run(profile)
        except Exception as error:
            print("FAILED")
            raise Stop(f"The live self-test for {profile} could not run, so nothing was released:\n"
                       f"  {type(error).__name__}: {error}") from error
        wrong = [case for case in results if case[2] == "FAIL"]
        local = sum(is_local(case[1]) for case in results)
        results = [case for case in results if not is_local(case[1])]
        missed = [f"{name} ({endpoint}): {detail}" for name, endpoint, status, detail in results
                  if status == "UNREACHABLE"]
        unreachable = len(missed)
        left = [case for case in results if case[2] == "LEFT OUT"]
        run_cases = len(results) - len(left)
        left_line = (f", {len(left)} left out: {'; '.join(sorted({case[3] for case in left}))}"
                     if left else "")
        public = "public " if local else ""
        here = f"; and {local} correct on local servers, not in the share" if local else ""
        if wrong:
            print("FAILED")
            named = "\n".join(f"  {name} ({endpoint}): {detail}" for name, endpoint, _, detail in wrong)
            raise Stop(
                f"The live self-test for {profile} has {len(wrong)} wrong case(s), so nothing was released:\n"
                f"{named}\n\nThe whole run: ./pqc selftest --profile {profile}"
            )
        reached = run_cases - unreachable
        if not run_cases or reached / run_cases < floor:
            print("FAILED")
            share = reached / run_cases if run_cases else 0.0
            raise Stop(
                "Not enough endpoints answered; try again later.\n"
                f"  The live self-test for {profile} reached {reached} of {run_cases} {public}cases "
                f"({_percent(share)}){left_line}, and a release needs {_percent(floor)} "
                "(release.live_selftest_min_reached in common.yaml). Nothing was released."
                + "".join(f"\n  not reached: {named}" for named in missed)
            )
        print(f"ok ({reached} {public}correct, {unreachable} unreachable{left_line}{here})")
        for named in missed:
            print(f"    not reached: {named}")


# --- the release ------------------------------------------------------------------------------

def release(bump: str | None, assume_yes: bool, skip_checks: bool, wait: bool, dry_run: bool,
            skip_live: bool = False,
            live: Callable[[list[str]], None] = run_live_selftest) -> int:
    package = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["name"]
    slug = github_slug(git("remote", "get-url", "origin")) or "NFH26/pqscan"

    branch = git("rev-parse", "--abbrev-ref", "HEAD")
    if branch != "main":
        raise Stop(f"You are on '{branch}'. Releases are made from main: git switch main")
    if git("status", "--porcelain", "--untracked-files=no"):
        raise Stop("There are uncommitted changes. Commit or stash them first, then run this again.")
    git("fetch", "--quiet", "--tags", "origin")
    behind = int(git("rev-list", "--count", "HEAD..origin/main"))
    if behind:
        raise Stop(f"main is {behind} commit(s) behind GitHub. Run git pull first.")

    changelog = CHANGELOG.read_text(encoding="utf-8")
    notes = unreleased_notes(changelog)
    if not notes:
        raise Stop(
            "CHANGELOG.md has nothing under '## [Unreleased]'. Write what changed there first:\n"
            "that text becomes the release notes."
        )

    previous = last_release_tag()
    current = previous.removeprefix("v") if previous else None
    # Asked only where a person can answer. --yes means nobody is asked anything, so the
    # version has to be on the command line.
    can_ask = sys.stdin.isatty() and not assume_yes
    version = choose_version(bump, current, notes, ask=input if can_ask else None)
    tag = f"v{version}"
    if subprocess.run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"],
                      cwd=ROOT, capture_output=True).returncode == 0:
        raise Stop(f"The tag {tag} already exists here. Pick another version.")
    if git("ls-remote", "--tags", "origin", tag):
        raise Stop(f"The tag {tag} already exists on GitHub. Pick another version.")

    commits = git("log", "--oneline", f"{previous}..HEAD") if previous else git("log", "--oneline", "-10")
    # An exact number is taken as typed. Where it is a patch number and the notes say more,
    # that is said before anything is published, so it is a decision and not an accident.
    more = more_than_a_patch(notes)
    caution = (
        f"Note: {version} is a patch number, and the notes have: {', '.join(more)}."
        if more and patch_sized(current, version) else ""
    )

    print(f"\nRelease {package} {version}  (last release: {previous or 'none'})\n")
    print("Commits since then:")
    print("\n".join(f"  {line}" for line in commits.splitlines()) or "  none")
    print("\nRelease notes (from CHANGELOG.md, and the body of the GitHub release):")
    print("\n".join(f"  {line}" for line in notes.splitlines()))
    print()
    if caution:
        print(caution + "\n")

    if not skip_checks:
        print("Checking before anything changes:")
        run_checks()
        print()

    skipped = "The live self-test was skipped (--skip-live): no case was checked against a real endpoint."
    if skip_live:
        print(skipped + "\n")
    else:
        print("Live self-test, every profile, against endpoints with a known answer:")
        live(installed_profiles())
        print()

    if dry_run:
        print(f"Dry run: would commit the changelog, tag {tag}, push main and {tag}, "
              f"then wait for {package} {version} on PyPI. Nothing was changed.")
        return 0

    if not assume_yes:
        if not sys.stdin.isatty():
            raise Stop("No terminal to confirm on. Add --yes to release without asking.")
        if caution:
            print(caution)
        if skip_live:
            print(skipped)
        answer = input(f"Publish {package} {version} to GitHub and PyPI? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Nothing was changed.")
            return 1

    today = datetime.datetime.now(tz=datetime.UTC).astimezone().date().isoformat()
    stamped = stamp_changelog(changelog, version, today)
    if version_notes(stamped, version) != notes:
        raise Stop("The changelog stamped for this version would not give the notes shown above "
                   "as the GitHub release body. Nothing was changed.")
    CHANGELOG.write_text(stamped, encoding="utf-8")
    git("add", "CHANGELOG.md")
    git("commit", "--quiet", "-m", f"PQScan {version}")
    git("tag", "-a", tag, "-m", f"PQScan {version}")

    # Both or neither. A tag on GitHub whose commit is not on main, or main without its tag,
    # is the half-finished state this script exists to prevent.
    pushed = subprocess.run(["git", "push", "--atomic", "origin", "HEAD:main", f"refs/tags/{tag}"],
                            cwd=ROOT, capture_output=True, text=True)
    if pushed.returncode != 0:
        # Put things back as they were: the tree was clean before, and only the changelog
        # commit and the tag were added.
        subprocess.run(["git", "tag", "-d", tag], cwd=ROOT, capture_output=True)
        subprocess.run(["git", "reset", "--quiet", "--hard", "HEAD~1"], cwd=ROOT, capture_output=True)
        raise Stop(
            "The push was refused, so nothing was published. The local changelog commit and tag\n"
            f"have been undone.\n\n{(pushed.stderr or pushed.stdout).strip()}"
        )

    actions = f"https://github.com/{slug}/actions/workflows/release.yml"
    print(f"Pushed main and {tag}. The release workflow is building it now:\n  {actions}\n")
    if not wait:
        print(f"Not waiting for PyPI. Check https://pypi.org/project/{package}/{version}/ in a few minutes.")
        return 0

    print(f"Waiting for {package} {version} on PyPI (usually 1 to 3 minutes)", end="", flush=True)
    deadline = time.monotonic() + 15 * 60
    while time.monotonic() < deadline:
        if on_pypi(package, version):
            print(" live.\n")
            print(f"{package} {version} is on PyPI and GitHub.")
            print(f"  https://pypi.org/project/{package}/{version}/")
            print(f"  https://github.com/{slug}/releases/tag/{tag}")
            print(f"Upgrade with: pipx upgrade {package}")
            return 0
        print(".", end="", flush=True)
        time.sleep(15)
    print(" not yet.\n")
    print(f"{version} is not on PyPI after 15 minutes. The workflow run says why:\n  {actions}")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="./pqc release",
        description="Check, tag and publish a new PQScan release to GitHub and PyPI.",
    )
    # No default. A default that guessed the number published 0.7.0 as 0.6.1.
    parser.add_argument("version", nargs="?", default=None,
                        help="an exact version like 0.7.1, or patch, minor, major. With none you "
                             "are asked: the number is never guessed")
    parser.add_argument("-y", "--yes", action="store_true", help="do not ask before publishing")
    parser.add_argument("--dry-run", action="store_true", help="run the checks and show the plan only")
    parser.add_argument("--skip-checks", action="store_true", help="skip tests, lint and the offline self-test")
    parser.add_argument("--skip-live", action="store_true",
                        help="skip the live self-test, for when there is no network. The run says it was skipped")
    parser.add_argument("--no-wait", action="store_true", help="do not wait for PyPI after pushing")
    parser.add_argument("--notes-for", metavar="VERSION",
                        help="print the CHANGELOG notes of VERSION (or a tag such as v0.7.3) and stop. "
                             "The release workflow uses them as the body of the GitHub release")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.notes_for:
            print(version_notes(CHANGELOG.read_text(encoding="utf-8"), args.notes_for))
            return 0
        return release(args.version, args.yes, args.skip_checks, not args.no_wait, args.dry_run, args.skip_live)
    except Stop as stop:
        print(f"\n{stop}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
