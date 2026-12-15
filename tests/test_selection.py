"""Which profile a run uses, and why.

The order is the user's word first: --profile, then PQSCAN_PROFILE or a saved answer, then a
hint from the targets' domain, then the default. A name that is not installed is an error at
every step, never a silent fallback: a scan meant for one standard must not come back judged
by another.
"""
import shutil

import pytest

from pqc_scan import profile
from pqc_scan.selection import choose_profile, read_saved_choice, saved_choice_path

# Everything the second profile is known by is made up, and chosen so that no real profile
# will ever take it. `.example` is reserved for documentation (RFC 2606) and `.مثال` is the
# same word in Arabic, in no registry. A real country's domain here would clash with the
# profile of that country's standard the day it ships, and the hint would go to the real one.
HINTED = "one.gov.example"
HINTED_TOO = "two.gov.example."
HINTED_IDN = "موقع.مثال"
HINTED_IDN_ASCII = "xn--4gbrim.xn--mgbh0fb"
NOT_INSTALLED = "zz_not_installed"


@pytest.fixture
def two_profiles(tmp_path, monkeypatch):
    """The real rules plus a second profile, `other`, hinted at by .example and .مثال."""
    target = tmp_path / "rules"
    shutil.copytree(profile.RULES_DIR, target, ignore=shutil.ignore_patterns("__pycache__"))
    text = (target / "asd_ism.yaml").read_text(encoding="utf-8")
    for old, new in (
        ('name: "asd_ism"', 'name: "other"'),
        ('title: "ASD ISM"', 'title: "Other Standard"'),
        ('aliases: ["ism", "asd"]', 'aliases: ["oth"]'),
        ('tld_hints: ["au"]', 'tld_hints: ["example", "مثال"]'),
    ):
        assert text.count(old) == 1
        text = text.replace(old, new)
    (target / "other.yaml").write_text(text, encoding="utf-8")
    monkeypatch.setattr(profile, "RULES_DIR", target)
    profile.common.cache_clear()
    yield target
    profile.common.cache_clear()


@pytest.fixture
def one_profile(tmp_path, monkeypatch):
    """The real rules with every profile but asd_ism left out, however many are installed."""
    target = tmp_path / "rules"
    shutil.copytree(profile.RULES_DIR, target, ignore=shutil.ignore_patterns("__pycache__"))
    for name in profile.available_profiles():
        if name != "asd_ism":
            (target / f"{name}.yaml").unlink()
    monkeypatch.setattr(profile, "RULES_DIR", target)
    profile.common.cache_clear()
    yield target
    profile.common.cache_clear()


def test_with_nothing_chosen_the_default_is_used_and_said():
    choice = choose_profile(None, ["example.com"], environ={})
    assert (choice.name, choice.title, choice.reason) == ("asd_ism", "ASD ISM", "the default")
    assert choice.line() == "Profile: asd_ism (ASD ISM), the default"


@pytest.mark.parametrize("name", ["asd_ism", "ism", "ASD", " Ism "])
def test_the_flag_takes_a_name_or_an_alias(name):
    choice = choose_profile(name, ["example.com"], environ={})
    assert (choice.name, choice.reason) == ("asd_ism", "set with --profile")


def test_the_flag_beats_everything_else(two_profiles, tmp_path):
    """--profile asd_ism gives ISM results whatever the environment, the saved answer or the
    targets say."""
    environ = {"PQSCAN_PROFILE": "other", "PQSCAN_CONFIG_DIR": str(tmp_path / "config")}
    saved_choice_path(environ).parent.mkdir(parents=True)
    saved_choice_path(environ).write_text("other\n", encoding="utf-8")
    choice = choose_profile("asd_ism", [HINTED, HINTED_TOO], environ=environ)
    assert (choice.name, choice.reason) == ("asd_ism", "set with --profile")


def test_the_environment_beats_the_saved_answer_and_the_hint(two_profiles, tmp_path):
    environ = {"PQSCAN_PROFILE": "oth", "PQSCAN_CONFIG_DIR": str(tmp_path / "config")}
    saved_choice_path(environ).parent.mkdir(parents=True)
    saved_choice_path(environ).write_text("asd_ism\n", encoding="utf-8")
    choice = choose_profile(None, ["ato.gov.au"], environ=environ)
    assert (choice.name, choice.reason) == ("other", "set with PQSCAN_PROFILE")


def test_the_saved_answer_beats_the_hint(two_profiles, tmp_path):
    environ = {"PQSCAN_CONFIG_DIR": str(tmp_path / "config")}
    saved_choice_path(environ).parent.mkdir(parents=True)
    saved_choice_path(environ).write_text("asd_ism\n", encoding="utf-8")
    choice = choose_profile(None, [HINTED], environ=environ)
    assert choice.name == "asd_ism"
    assert choice.reason.startswith("your saved choice (")


@pytest.mark.parametrize(("hosts", "expected", "said"), [
    ([HINTED], "other", "the target is under .example"),
    ([HINTED, HINTED_TOO], "other", "every target is under .example"),
    ([HINTED_IDN], "other", "under .مثال"),
    ([HINTED_IDN_ASCII], "other", "under .xn--mgbh0fb"),
    (["ato.gov.au", "example.com.au"], "asd_ism", "every target is under .au"),
])
def test_a_hint_applies_when_every_target_points_the_same_way(two_profiles, hosts, expected, said):
    choice = choose_profile(None, hosts, environ={})
    assert choice.name == expected
    # The line says a hint chose the profile, names the hint, and says how to overrule it.
    assert "picked by a domain hint" in choice.reason and said in choice.reason
    assert "--profile overrides it" in choice.reason


@pytest.mark.parametrize("hosts", [
    [HINTED, "ato.gov.au"],              # two profiles hinted
    [HINTED, "example.com"],             # one host says nothing
    ["192.0.2.10"], ["localhost"], [],
])
def test_targets_that_do_not_agree_give_no_hint(two_profiles, hosts):
    """A standard follows the organisation. A mixed list says nothing clear about which."""
    choice = choose_profile(None, hosts, environ={})
    assert (choice.name, choice.reason) == ("asd_ism", "the default")


@pytest.mark.parametrize(("requested", "environ", "said"), [
    (NOT_INSTALLED, {}, f"'{NOT_INSTALLED}' is not an installed profile"),
    ("../../etc/passwd", {}, "is not an installed profile"),
    (None, {"PQSCAN_PROFILE": "nope"}, "PQSCAN_PROFILE: 'nope' is not an installed profile"),
])
def test_an_unknown_name_is_an_error_never_a_fallback(requested, environ, said):
    with pytest.raises(profile.ProfileError) as caught:
        choose_profile(requested, ["ato.gov.au"], environ=environ)
    message = str(caught.value)
    assert said in message
    # The message lists what is installed, so the fix is one line away.
    assert "asd_ism (or ism, asd)" in message


def test_a_saved_answer_for_a_profile_that_is_gone_is_an_error(tmp_path):
    environ = {"PQSCAN_CONFIG_DIR": str(tmp_path)}
    (tmp_path / "profile").write_text("removed_profile\n", encoding="utf-8")
    with pytest.raises(profile.ProfileError, match="Delete that file or pass --profile"):
        choose_profile(None, ["example.com"], environ=environ)


def test_the_first_run_question_is_asked_once_and_its_answer_saved(two_profiles, tmp_path):
    environ = {"PQSCAN_CONFIG_DIR": str(tmp_path / "config")}
    asked = []

    def ask(titles, suggested):
        asked.append((titles, suggested))
        return "oth"

    first = choose_profile(None, [HINTED], environ=environ, ask=ask)
    assert first.name == "other" and first.reason.startswith("your choice, saved in ")
    # Enter picks the default profile, also when every target points to another one. The
    # hint is never applied behind the user's back, and it does not change what Enter does.
    # The question lists every installed profile, so this looks for the two this test knows
    # and does not count the rest: the list grows when a real profile ships.
    assert len(asked) == 1
    titles, suggested = asked[0]
    assert suggested == profile.default_profile() == "asd_ism"
    assert titles["asd_ism"] == "ASD ISM" and titles["other"] == "Other Standard"
    assert read_saved_choice(environ) == "other"

    second = choose_profile(None, ["ato.gov.au"], environ=environ, ask=ask)
    assert second.name == "other" and second.reason.startswith("your saved choice (")
    assert len(asked) == 1


def test_with_one_profile_installed_nobody_is_asked(one_profile, tmp_path):
    assert profile.available_profiles() == ["asd_ism"]

    def ask(titles, suggested):
        raise AssertionError("there is nothing to choose between")

    choice = choose_profile(None, ["example.com"], environ={"PQSCAN_CONFIG_DIR": str(tmp_path)}, ask=ask)
    assert choice.name == "asd_ism"
    assert read_saved_choice({"PQSCAN_CONFIG_DIR": str(tmp_path)}) is None


def test_an_alias_shared_by_two_profiles_is_refused(two_profiles):
    path = two_profiles / "other.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace('aliases: ["oth"]', 'aliases: ["ism"]'), encoding="utf-8")
    with pytest.raises(profile.ProfileError, match="alias of more than one profile"):
        choose_profile("ism", ["example.com"], environ={})


def test_the_first_run_question_says_what_enter_picks(monkeypatch, capsys):
    from pqc_scan import cli

    seen = {}

    def prompt(text, default=None):
        seen["text"], seen["default"] = text, default
        return default

    monkeypatch.setattr(cli.typer, "prompt", prompt)
    answer = cli._ask_profile({"asd_ism": "ASD ISM", "other": "Other Standard"}, "asd_ism")
    assert answer == "asd_ism" and seen["default"] == "asd_ism"
    assert "Press Enter for asd_ism." in " ".join(capsys.readouterr().out.split())
