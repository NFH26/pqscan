"""Where rule files are found and how they are read.

Two kinds of file live in pqc_scan/rules/. A profile (asd_ism.yaml and its companions) holds
one standard's positions. common.yaml holds facts about the wire that no standard changes:
what a TLS group is called, its codepoint, what a real client offers. Keeping the two apart
is what lets a second standard be added without touching the first.
"""
from __future__ import annotations

import copy
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from pqc_scan import schema

RULES_DIR = Path(__file__).resolve().parent / "rules"

# A companion file is named by the profile, so the name is checked before it is used: a bare
# file name, nothing that could step out of the rules folder.
_FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class ProfileError(ValueError):
    """A rule file is missing, misnamed or malformed. The message says which and where."""


def companion_path(profile_block: dict[str, Any], kind: str) -> Path:
    """The file a profile names under `profile.files.<kind>`, checked to be inside rules/."""
    name = (profile_block.get("files") or {}).get(kind)
    owner = profile_block.get("name", "?")
    if not isinstance(name, str) or not name:
        raise ProfileError(f"profile '{owner}' does not name its {kind} file (profile.files.{kind})")
    if not _FILE_NAME.fullmatch(name) or ".." in name:
        raise ProfileError(f"profile '{owner}': files.{kind} must be a plain file name, not {name!r}")
    path = RULES_DIR / name
    if not path.is_file():
        raise ProfileError(f"profile '{owner}': files.{kind} names {name}, which is not in the rules folder")
    return path


def load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@lru_cache(maxsize=64)
def _read_checked(path_text: str, modified: int, size: int, kind: str) -> Any:
    path = Path(path_text)
    report = schema.check_file(path, getattr(schema, kind))
    if report.problems:
        shown = "; ".join(str(item) for item in report.problems[:5])
        more = f" (and {len(report.problems) - 5} more)" if len(report.problems) > 5 else ""
        raise ProfileError(f"{path.name} cannot be loaded: {shown}{more}")
    return load_yaml(path)


def read_checked(path: Path, kind: str) -> Any:
    """A rule file, checked against its schema first. A file with a wrong type, an unknown
    key or a repeated key is refused, with the line it is on.

    `kind` names the schema: PROFILE, SCORING or COMMON. Checked once per version of the file;
    the caller gets its own copy, so one engine cannot change another's rules.
    """
    stat = path.stat()
    return copy.deepcopy(_read_checked(str(path), stat.st_mtime_ns, stat.st_size, kind))


def available_profiles() -> list[str]:
    """Every profile in the rules folder: a YAML file with a `profile` block."""
    names = []
    for path in sorted(RULES_DIR.glob("*.yaml")):
        try:
            data = load_yaml(path)
        except yaml.YAMLError:
            continue
        if isinstance(data, dict) and isinstance(data.get("profile"), dict):
            names.append(path.stem)
    return names


def load_profile(name: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """A profile's rules and its scoring weights, both checked."""
    rules = read_checked(RULES_DIR / f"{name}.yaml", "PROFILE")
    spec = rules["profile"]["spec"]
    if spec not in schema.SPEC_VERSIONS:
        raise ProfileError(
            f"profile '{name}' follows contract version {spec!r}; this engine reads "
            f"{', '.join(schema.SPEC_VERSIONS)}"
        )
    scoring = read_checked(companion_path(rules["profile"], "scoring"), "SCORING")
    return rules, scoring


def reference_list(profile_block: dict[str, Any]) -> tuple[re.Pattern[str], set[str], str, str]:
    """How this profile writes a reference, and every reference its source really has.

    Returns the pattern, the known references, the list's file name and its catalog version
    (or "unknown"). The list is text: `#` comments, then one reference per line, optionally
    followed by a tab and a title.
    """
    settings = profile_block["references"]
    owner = profile_block.get("name", "?")
    name = settings["file"]
    if not _FILE_NAME.fullmatch(name) or ".." in name:
        raise ProfileError(f"profile '{owner}': references.file must be a plain file name, not {name!r}")
    try:
        pattern = re.compile(settings["pattern"])
    except re.error as error:
        raise ProfileError(f"profile '{owner}': references.pattern is not a valid pattern: {error}") from error
    path = RULES_DIR / name
    if not path.is_file():
        raise ProfileError(f"profile '{owner}': references.file names {name}, which is not in the rules folder")
    version = "unknown"
    known: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# catalog version:"):
            version = line.split(":", 1)[1].strip()
        elif line.strip() and not line.startswith("#"):
            known.add(line.split("\t", 1)[0].strip())
    return pattern, known, name, version


@lru_cache(maxsize=1)
def common() -> dict[str, Any]:
    """The shared wire facts, parsed once.

    Cached because the TLS probe asks for a codepoint on every handshake, and enumerating
    seventeen groups used to parse a rule file seventeen times per host.
    """
    return read_checked(RULES_DIR / "common.yaml", "COMMON")


def tls_group_codepoints() -> dict[str, int]:
    """TLS group name -> IANA codepoint, in the order the capability probe tries them."""
    return {str(name): int(str(code), 16) for name, code in common()["tls_groups"].items()}


def default_client_groups() -> list[str]:
    """The groups a real client offers, in its order."""
    return [str(name) for name in common()["default_client_groups"]]


def is_post_quantum(name: str | None) -> bool:
    """Is this key exchange post-quantum or a post-quantum hybrid, whatever a standard thinks
    of it?

    A fact about the algorithm, read off its name. Classifying it is the profile's job.
    """
    lowered = (name or "").lower()
    return any(str(marker).lower() in lowered for marker in common()["post_quantum_markers"])
