"""tools/release.py: the pure parts. The git and network steps are exercised by --dry-run."""
import importlib.util
import re
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent.parent / "tools" / "release.py"
_spec = importlib.util.spec_from_file_location("release", _PATH)
release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release)


@pytest.mark.parametrize(("current", "bump", "expected"), [
    ("0.5.1", "patch", "0.5.2"),
    ("0.5.1", "minor", "0.6.0"),
    ("0.5.1", "major", "1.0.0"),
    ("0.5.9", "patch", "0.5.10"),
    ("0.5.1", "0.7.0", "0.7.0"),
    (None, "0.1.0", "0.1.0"),
])
def test_next_version(current, bump, expected):
    assert release.next_version(current, bump) == expected


@pytest.mark.parametrize(("current", "bump"), [
    ("0.5.1", "0.5.1"),     # already released
    ("0.5.1", "0.4.9"),     # going backwards
    ("0.5.1", "v0.6.0"),    # the tag, not the version
    ("0.5.1", "big"),
    (None, "patch"),        # nothing to bump from
])
def test_next_version_refuses_what_cannot_be_right(current, bump):
    with pytest.raises(release.Stop):
        release.next_version(current, bump)


CHANGELOG = """# Changelog

## [Unreleased]

### Fixed

- AES-128 is flagged on TLS 1.3.

## [0.5.1] - 2026-11-21

- Earlier.
"""


def test_unreleased_notes_stop_at_the_previous_release():
    notes = release.unreleased_notes(CHANGELOG)
    assert notes.startswith("### Fixed")
    assert "AES-128" in notes
    assert "Earlier" not in notes


def test_an_empty_unreleased_section_has_no_notes():
    assert release.unreleased_notes("# Changelog\n\n## [Unreleased]\n\n## [0.5.1] - x\n- a\n") == ""
    assert release.unreleased_notes("# Changelog\n\n## [0.5.1] - x\n- a\n") == ""


def test_stamping_moves_the_notes_under_the_new_version():
    stamped = release.stamp_changelog(CHANGELOG, "0.5.2", "2026-11-22")
    assert "## [Unreleased]\n\n## [0.5.2] - 2026-11-22\n\n### Fixed" in stamped
    # The next round starts empty, and the release itself must now carry the entry the
    # offline self-test looks for.
    assert release.unreleased_notes(stamped) == ""
    assert "0.5.2" in stamped
    assert stamped.count("## [0.5.1]") == 1


@pytest.mark.parametrize("url", [
    "https://github.com/NFH26/pqscan.git",
    "https://github.com/NFH26/pqscan",
    "git@github.com:NFH26/pqscan.git",
])
def test_github_slug(url):
    assert release.github_slug(url) == "NFH26/pqscan"


# --------------------------------------------------------------------------------------
# The version is never guessed
# --------------------------------------------------------------------------------------
#
# What happened: `./pqc release` with no version took the next patch number, and the 0.7.0
# code was published as 0.6.1. Its notes had an Added section, a new profile and results that
# changed. Nothing compared the notes with the number.

FIXES_ONLY = "### Fixed\n\n- A reset on the second connection is reported.\n\n### Changed\n\n- Wording.\n"
ADDS = "### Added\n\n- A second profile.\n\n### Fixed\n\n- A typo.\n"


def _released_notes(version: str) -> str:
    """The notes of one release, from the real CHANGELOG.md."""
    text = (Path(__file__).resolve().parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
    start = re.search(rf"^## \[{re.escape(version)}\].*$", text, flags=re.MULTILINE)
    assert start, version
    rest = text[start.end():]
    return re.split(r"^## \[", rest, maxsplit=1, flags=re.MULTILINE)[0]


def _nobody_to_ask(prompt: str) -> str:
    raise AssertionError("nobody may be asked here: " + prompt)


def test_the_parser_has_no_default_version():
    assert release.build_parser().parse_args([]).version is None
    assert release.build_parser().parse_args(["0.7.1", "--dry-run"]).version == "0.7.1"


@pytest.mark.parametrize(("notes", "expected"), [
    (FIXES_ONLY, []),
    (ADDS, ["Added"]),
    ("### ISM results that change\n\ntext\n", ["ISM results that change"]),
    ("### Results that change\n", ["Results that change"]),
    ("### Rule profile\n\n- rules 2026.12.1\n", ["Rule profile"]),
    ("### New profile: NCS-2:2026 (`nca_ncs2`)\n", ["New profile: NCS-2:2026 (`nca_ncs2`)"]),
    ("#### added\n", ["added"]),
    # Words in a sentence or a bullet are not a heading.
    ("### Fixed\n\n- Added a missing name. Results that change are listed below.\n", []),
    ("### Changed\n\n#### What does not change\n", []),
])
def test_the_headings_that_make_a_release_more_than_a_patch(notes, expected):
    assert release.more_than_a_patch(notes) == expected


def test_the_notes_that_went_out_as_a_patch_are_more_than_a_patch():
    # The real notes of that release, which the changelog keeps under 0.6.1.
    more = release.more_than_a_patch(_released_notes("0.6.1"))
    assert "Added" in more and "ISM results that change" in more and "Rule profile" in more
    assert any(heading.startswith("New profile") for heading in more)
    # Told `patch`, the tool refuses and names what it saw. Told nothing, it does not guess.
    with pytest.raises(release.Stop, match="more than a patch") as refused:
        release.choose_version("patch", "0.6.0", _released_notes("0.6.1"))
    assert "0.6.1" in str(refused.value) and "Added" in str(refused.value)
    with pytest.raises(release.Stop, match="never guessed"):
        release.choose_version(None, "0.6.0", _released_notes("0.6.1"))
    assert release.choose_version("0.7.0", "0.6.0", _released_notes("0.6.1"), ask=_nobody_to_ask) == "0.7.0"
    assert release.choose_version("minor", "0.6.0", _released_notes("0.6.1"), ask=_nobody_to_ask) == "0.7.0"


@pytest.mark.parametrize("version", ["0.5.1", "0.5.2"])
def test_the_real_patch_releases_are_still_patches(version):
    # The rule must not refuse what was rightly a patch: notes with fixes and changes only.
    assert release.more_than_a_patch(_released_notes(version)) == []


def test_with_no_version_the_person_is_asked_and_the_answer_is_used():
    asked: list[str] = []

    def answers(reply: str):
        def ask(prompt: str) -> str:
            asked.append(prompt)
            return reply
        return ask

    assert release.choose_version(None, "0.7.0", FIXES_ONLY, ask=answers("patch")) == "0.7.1"
    assert release.choose_version(None, "0.7.0", ADDS, ask=answers(" minor ")) == "0.8.0"
    assert release.choose_version(None, "0.7.0", ADDS, ask=answers("0.7.1")) == "0.7.1"
    # The question names the last release and what each word would give, and says what the
    # notes hold when they are more than a patch.
    assert "The last release is 0.7.0." in asked[0] and "0.7.1" in asked[0] and "0.8.0" in asked[0] and "1.0.0" in asked[0]
    assert "more than a patch" not in asked[0]
    assert "The notes have: Added. That is more than a patch." in asked[1]
    # Enter is not an answer, and `patch` on such notes is refused at the question too.
    with pytest.raises(release.Stop, match="nothing was released"):
        release.choose_version(None, "0.7.0", FIXES_ONLY, ask=answers(""))
    with pytest.raises(release.Stop, match="more than a patch"):
        release.choose_version(None, "0.7.0", ADDS, ask=answers("patch"))


def test_with_nobody_to_ask_a_missing_version_stops_the_release():
    with pytest.raises(release.Stop) as stopped:
        release.choose_version(None, "0.7.0", FIXES_ONLY)
    said = str(stopped.value)
    assert "never guessed" in said and "patch   0.7.1" in said and "minor   0.8.0" in said


def test_a_given_version_is_taken_as_typed():
    assert release.choose_version("patch", "0.7.0", FIXES_ONLY, ask=_nobody_to_ask) == "0.7.1"
    # An exact number is a decision, even a patch number on notes that are more than a
    # patch. The release says so before it asks to publish.
    assert release.choose_version("0.7.1", "0.7.0", ADDS, ask=_nobody_to_ask) == "0.7.1"
    assert release.patch_sized("0.7.0", "0.7.1") and not release.patch_sized("0.7.0", "0.8.0")
    assert not release.patch_sized(None, "0.1.0")
    with pytest.raises(release.Stop, match="not newer"):
        release.choose_version("0.7.0", "0.7.0", FIXES_ONLY)


# --------------------------------------------------------------------------------------
# The live self-test before publishing
# --------------------------------------------------------------------------------------

def _live(by_profile):
    def run(profile):
        return by_profile[profile]
    return run


CLEAN = [("TLS hybrid post-quantum", "cloudflare.com:443", "PASS", ""),
         ("TLS classical", "google.com:443", "PASS", ""),
         ("SSH hybrid", "github.com:22", "PASS", ""),
         ("RC4-only host is measured", "rc4.badssl.com:443", "UNREACHABLE", "not reachable from here (connection_reset)")]
WRONG = ("Self-signed certificate is detected", "self-signed.badssl.com:443", "FAIL",
         "not measured (no confidentiality score)")


def test_unreachable_cases_are_allowed(capsys):
    release.run_live_selftest(["asd_ism", "nca_ncs2"], _live({"asd_ism": CLEAN, "nca_ncs2": CLEAN}))
    out = capsys.readouterr().out
    assert out.count("ok (3 correct, 1 unreachable)") == 2
    assert out.count("not reached: RC4-only host is measured (rc4.badssl.com:443): not reachable from here (connection_reset)") == 2
    assert "live self-test, asd_ism" in out and "live self-test, nca_ncs2" in out


@pytest.mark.parametrize("failing", ["asd_ism", "nca_ncs2"])
def test_any_wrong_case_stops_the_release_with_the_case_named(failing):
    runs = {"asd_ism": CLEAN, "nca_ncs2": CLEAN, failing: [*CLEAN, WRONG]}
    with pytest.raises(release.Stop) as stop:
        release.run_live_selftest(["asd_ism", "nca_ncs2"], _live(runs))
    message = str(stop.value)
    assert f"The live self-test for {failing} has 1 wrong case(s), so nothing was released" in message
    assert "Self-signed certificate is detected (self-signed.badssl.com:443): not measured (no confidentiality score)" in message
    assert f"./pqc selftest --profile {failing}" in message


def _cases(reached: int, unreachable: int) -> list[tuple[str, str, str, str]]:
    return ([(f"case {n}", f"host{n}.example:443", "PASS", "") for n in range(reached)]
            + [(f"case {n}", f"gone{n}.example:443", "UNREACHABLE", "not reachable from here (timeout)")
               for n in range(unreachable)])


def test_the_floor_is_75_percent_and_lives_in_common_yaml():
    from pqc_scan import profile

    assert profile.common()["release"]["live_selftest_min_reached"] == 0.75
    assert release.live_floor() == 0.75


def test_the_release_run_that_answered_too_little_stops_the_release(capsys):
    # The 0.7.2 release: the ISM live self-test passed with 11 correct and 12 unreachable.
    with pytest.raises(release.Stop) as stop:
        release.run_live_selftest(["asd_ism", "nca_ncs2"], _live({"asd_ism": _cases(11, 12), "nca_ncs2": CLEAN}))
    assert str(stop.value) == (
        "Not enough endpoints answered; try again later.\n"
        "  The live self-test for asd_ism reached 11 of 23 cases (47.8%), and a release needs 75% "
        "(release.live_selftest_min_reached in common.yaml). Nothing was released."
        + "".join(f"\n  not reached: case {n} (gone{n}.example:443): not reachable from here (timeout)" for n in range(12))
    )
    assert "live self-test, nca_ncs2" not in capsys.readouterr().out


@pytest.mark.parametrize(("reached", "unreachable", "stops"), [
    (3, 1, False),    # 75%: at the floor goes ahead
    (18, 5, False),   # 78.3%
    (17, 6, True),    # 73.9%
    (15, 5, False),   # 20 cases, 75%
    (14, 6, True),    # 70%
    (0, 4, True),
])
def test_the_floor_counts_the_cases_reached(reached, unreachable, stops):
    run = _live({"nca_ncs2": _cases(reached, unreachable)})
    if stops:
        with pytest.raises(release.Stop, match="Not enough endpoints answered; try again later"):
            release.run_live_selftest(["nca_ncs2"], run)
    else:
        release.run_live_selftest(["nca_ncs2"], run)


def test_the_floor_is_read_from_the_value_given():
    run = _live({"asd_ism": _cases(1, 1)})
    release.run_live_selftest(["asd_ism"], run, floor=0.5)
    with pytest.raises(release.Stop):
        release.run_live_selftest(["asd_ism"], run, floor=0.51)


def test_a_profile_with_no_live_case_reaches_none():
    with pytest.raises(release.Stop, match="reached 0 of 0 cases"):
        release.run_live_selftest(["asd_ism"], _live({"asd_ism": []}))


def test_a_wrong_case_is_named_even_when_few_answered():
    with pytest.raises(release.Stop) as stop:
        release.run_live_selftest(["asd_ism"], _live({"asd_ism": [*_cases(1, 12), WRONG]}))
    assert "has 1 wrong case(s)" in str(stop.value)


@pytest.mark.parametrize("value", ["0", "1.5", "-0.75"])
def test_a_floor_outside_0_to_1_is_refused(value, monkeypatch):
    from pqc_scan import profile

    common = dict(profile.common())
    common["release"] = {"live_selftest_min_reached": float(value)}
    monkeypatch.setattr(profile, "common", lambda: common)
    with pytest.raises(profile.ProfileError, match="live_selftest_min_reached"):
        profile.live_selftest_min_reached()


def test_a_live_self_test_that_cannot_run_stops_the_release():
    def broken(profile):
        raise OSError("no route to host")

    with pytest.raises(release.Stop) as stop:
        release.run_live_selftest(["asd_ism"], broken)
    assert str(stop.value) == (
        "The live self-test for asd_ism could not run, so nothing was released:\n  OSError: no route to host"
    )


def test_every_installed_profile_is_run():
    assert release.installed_profiles() == ["asd_ism", "nca_ncs2"]


def test_the_parser_has_skip_live_and_it_is_off_by_default():
    assert release.build_parser().parse_args(["0.7.2"]).skip_live is False
    assert release.build_parser().parse_args(["0.7.2", "--skip-live"]).skip_live is True


@pytest.fixture
def ready_to_release(monkeypatch, tmp_path):
    """main, clean, not behind, notes under [Unreleased]: everything the release asks for
    before its checks, with git and the changelog stubbed."""
    answers = {
        ("remote", "get-url", "origin"): "git@github.com:NFH26/pqscan.git",
        ("rev-parse", "--abbrev-ref", "HEAD"): "main",
        ("status", "--porcelain", "--untracked-files=no"): "",
        ("rev-list", "--count", "HEAD..origin/main"): "0",
    }

    def git(*args):
        if args[:1] in (("fetch",), ("ls-remote",)):
            return ""
        if args[:1] == ("log",):
            return "abc1234 a change"
        return answers[args]

    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_text("# Changelog\n\n## [Unreleased]\n\n### Fixed\n\n- A fix.\n\n## [9.9.8] - 2026-01-01\n")
    monkeypatch.setattr(release, "git", git)
    monkeypatch.setattr(release, "CHANGELOG", changelog)
    monkeypatch.setattr(release, "last_release_tag", lambda: "v9.9.8")
    monkeypatch.setattr(release, "installed_profiles", lambda: ["asd_ism", "nca_ncs2"])


def test_the_release_runs_the_live_self_test_before_the_plan_ends(ready_to_release, capsys):
    ran = []
    code = release.release("9.9.9", assume_yes=True, skip_checks=True, wait=False, dry_run=True,
                           live=lambda profiles: ran.append(list(profiles)))
    assert code == 0 and ran == [["asd_ism", "nca_ncs2"]]
    out = capsys.readouterr().out
    assert out.index("Live self-test, every profile") < out.index("Dry run:")
    assert "skipped" not in out


def test_a_wrong_case_stops_the_release_before_anything_changes(ready_to_release, capsys):
    def wrong(profiles):
        raise release.Stop("The live self-test for asd_ism has 1 wrong case(s), so nothing was released")

    with pytest.raises(release.Stop, match="1 wrong case"):
        release.release("9.9.9", assume_yes=True, skip_checks=True, wait=False, dry_run=False, live=wrong)
    assert "Dry run:" not in capsys.readouterr().out


def test_skip_live_says_it_was_skipped_and_runs_nothing(ready_to_release, capsys):
    def must_not_run(profiles):
        raise AssertionError("the live self-test ran with --skip-live")

    code = release.release("9.9.9", assume_yes=True, skip_checks=True, wait=False, dry_run=True,
                           skip_live=True, live=must_not_run)
    assert code == 0
    assert "The live self-test was skipped (--skip-live)" in capsys.readouterr().out


# --------------------------------------------------------------------------------------
# The body of the GitHub release: the version's own notes
# --------------------------------------------------------------------------------------

ROOT = _PATH.parent.parent
STAMPED = """# Changelog

## [Unreleased]

## [0.7.4] - 2026-12-20

### Fixed

- A thing.

## [0.7.3] - 2026-12-16

### Changed

- Another thing.
"""


def test_a_versions_notes_are_its_section_only():
    assert release.version_notes(STAMPED, "0.7.4") == "### Fixed\n\n- A thing."
    assert release.version_notes(STAMPED, "0.7.3") == "### Changed\n\n- Another thing."


def test_a_tag_name_gives_the_same_notes():
    assert release.version_notes(STAMPED, "v0.7.4") == release.version_notes(STAMPED, "0.7.4")


@pytest.mark.parametrize(("changelog", "version", "says"), [
    (STAMPED, "0.7.5", "has no '## [0.7.5]' heading"),
    ("## [Unreleased]\n\n## [0.7.4] - 2026-12-20\n\n## [0.7.3] - 2026-12-16\n\n- x\n", "0.7.4", "nothing under '## [0.7.4]'"),
])
def test_no_notes_stops_rather_than_publishing_an_empty_body(changelog, version, says):
    with pytest.raises(release.Stop, match=re.escape(says)):
        release.version_notes(changelog, version)


def test_stamping_then_reading_gives_the_notes_shown_before_publishing():
    changelog = "# Changelog\n\n## [Unreleased]\n\n### Added\n\n- New.\n\n## [0.7.3] - 2026-12-16\n\n- Old.\n"
    stamped = release.stamp_changelog(changelog, "0.7.4", "2026-12-20")
    assert release.version_notes(stamped, "0.7.4") == release.unreleased_notes(changelog)


def test_every_released_version_in_the_changelog_has_notes():
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    versions = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", changelog, flags=re.MULTILINE)
    assert "0.7.3" in versions
    for version in versions:
        notes = release.version_notes(changelog, version)
        assert "## [" not in notes
    assert release.version_notes(changelog, "v0.7.3").startswith("### Rule profile")


def test_notes_for_prints_the_notes_and_stops(monkeypatch, capsys):
    monkeypatch.setattr(release.sys, "argv", ["release.py", "--notes-for", "v0.7.3"])
    assert release.main() == 0
    assert capsys.readouterr().out.startswith("### Rule profile")


def test_notes_for_a_version_with_none_fails(monkeypatch, capsys):
    monkeypatch.setattr(release.sys, "argv", ["release.py", "--notes-for", "9.9.9"])
    assert release.main() == 1
    assert "no '## [9.9.9]' heading" in capsys.readouterr().err


def test_the_release_workflow_uses_the_versions_notes_as_the_body():
    import yaml

    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["github-release"]["steps"]
    runs = [step["run"] for step in steps if "run" in step]
    assert any('tools/release.py --notes-for "$GITHUB_REF_NAME" > notes.md' in run for run in runs)
    publish = next(step for step in steps if str(step.get("uses", "")).startswith("softprops/action-gh-release"))
    assert publish["with"]["body_path"] == "notes.md"
    assert "body" not in publish["with"]
    # Only our notes: GitHub's list of merged pull requests is not appended.
    assert publish["with"]["generate_release_notes"] is False
    # The notes are written before the release is made.
    assert steps.index(publish) > max(i for i, step in enumerate(steps) if "notes.md" in step.get("run", ""))


def test_cases_left_out_count_neither_way(capsys):
    # 3 reached of 4 run is 75%. The 2 left out would make it 3 of 6 if they counted.
    left = [(f"DNSSEC {n}", "ato.gov.au:0", "LEFT OUT", "resolver doesn't return DNSSEC records (172.16.10.1)")
            for n in range(2)]
    release.run_live_selftest(["nca_ncs2"], _live({"nca_ncs2": [*CLEAN, *left]}))
    out = capsys.readouterr().out
    assert "ok (3 correct, 1 unreachable, 2 left out: resolver doesn't return DNSSEC records (172.16.10.1))" in out


def test_a_run_with_every_case_left_out_reached_none():
    left = [("DNSSEC", "ato.gov.au:0", "LEFT OUT", "resolver doesn't return DNSSEC records (172.16.10.1)")]
    with pytest.raises(release.Stop, match=r"reached 0 of 0 cases \(0%\), 1 left out"):
        release.run_live_selftest(["nca_ncs2"], _live({"nca_ncs2": left}))
