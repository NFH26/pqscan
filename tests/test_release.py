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

