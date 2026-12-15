"""Which profile a run uses, and why.

A standard follows the organisation, not the server. So the choice is the user's, in this
order, and the first that applies wins:

    1. --profile                      always wins
    2. PQSCAN_PROFILE, or the answer saved from the first-run question
    3. a top-level-domain hint, only when every target points to the same profile
    4. the default named in common.yaml

Where the server is hosted is never used. A Saudi entity behind a foreign cloud region would
get the wrong rules, and looking up an address means calling an outside service, which breaks
offline and internal use.

Every run says which profile it used and why. A name that is not an installed profile is an
error at every step: a scan meant for one standard never comes back judged by another.
"""
from __future__ import annotations

import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from pqc_scan import profile

ENVIRONMENT_VARIABLE = "PQSCAN_PROFILE"
CONFIG_VARIABLE = "PQSCAN_CONFIG_DIR"


@dataclass(frozen=True)
class Choice:
    name: str
    title: str
    # Why this profile, in words a person can act on. Printed with every run.
    reason: str

    def line(self) -> str:
        shown = f"{self.name} ({self.title})" if self.title else self.name
        return f"Profile: {shown}, {self.reason}"


def config_directory(environ: Mapping[str, str] | None = None) -> Path:
    """Where the saved choice lives. PQSCAN_CONFIG_DIR overrides the platform's usual place."""
    environ = os.environ if environ is None else environ
    if environ.get(CONFIG_VARIABLE):
        return Path(environ[CONFIG_VARIABLE])
    if sys.platform == "win32" and environ.get("APPDATA"):
        return Path(environ["APPDATA"]) / "pqscan"
    base = environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "pqscan"


def saved_choice_path(environ: Mapping[str, str] | None = None) -> Path:
    return config_directory(environ) / "profile"


def read_saved_choice(environ: Mapping[str, str] | None = None) -> str | None:
    try:
        text = saved_choice_path(environ).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def save_choice(name: str, environ: Mapping[str, str] | None = None) -> Path:
    path = saved_choice_path(environ)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(name + "\n", encoding="utf-8")
    return path


def choose_profile(
    requested: str | None,
    hostnames: list[str],
    *,
    environ: Mapping[str, str] | None = None,
    ask: Callable[[dict[str, str], str], str] | None = None,
) -> Choice:
    """Decide the profile for one run. Raises ProfileError for a name that is not installed.

    `ask` is the first-run question: given {name: title} and the name that Enter picks, which
    is always the default profile, it returns the user's answer. Pass it only when there is a person at a terminal to answer. It is used
    once, when more than one profile is installed and nothing has been chosen or saved; the
    answer is saved so the question is not asked again.
    """
    environ = os.environ if environ is None else environ
    blocks = profile.profile_blocks()

    def made(name: str, reason: str) -> Choice:
        return Choice(name, str(blocks.get(name, {}).get("title") or ""), reason)

    if requested:
        return made(profile.resolve_name(requested), "set with --profile")

    from_environment = (environ.get(ENVIRONMENT_VARIABLE) or "").strip()
    if from_environment:
        try:
            return made(profile.resolve_name(from_environment), f"set with {ENVIRONMENT_VARIABLE}")
        except profile.ProfileError as error:
            raise profile.ProfileError(f"{ENVIRONMENT_VARIABLE}: {error}") from error

    saved = read_saved_choice(environ)
    if saved:
        path = saved_choice_path(environ)
        try:
            return made(profile.resolve_name(saved), f"your saved choice ({path})")
        except profile.ProfileError as error:
            raise profile.ProfileError(
                f"the saved choice in {path}: {error}. Delete that file or pass --profile."
            ) from error

    hint = profile.hinted_profile(hostnames)
    fallback = profile.default_profile()

    if ask is not None and len(blocks) > 1:
        # Enter picks the default profile, whatever the targets are. A domain hint decides
        # only a run where nobody is asked. At the question the answer is the person's, and
        # the one that needs no typing is the same on every machine.
        titles = {name: str(block.get("title") or "") for name, block in blocks.items()}
        answer = profile.resolve_name(ask(titles, fallback))
        path = save_choice(answer, environ)
        return made(answer, f"your choice, saved in {path}")

    if hint:
        name, tld = hint
        targets = "the target is" if len(hostnames) == 1 else "every target is"
        return made(name, f"picked by a domain hint: {targets} under .{tld}. --profile overrides it")

    return made(fallback, "the default")
