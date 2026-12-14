"""Where rule files are found and how they are read.

Two kinds of file live in pqc_scan/rules/. A profile (asd_ism.yaml and its companions) holds
one standard's positions. common.yaml holds facts about the wire that no standard changes:
what a TLS group is called, its codepoint, what a real client offers. Keeping the two apart
is what lets a second standard be added without touching the first.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

RULES_DIR = Path(__file__).resolve().parent / "rules"


@lru_cache(maxsize=1)
def common() -> dict[str, Any]:
    """The shared wire facts, parsed once.

    Cached because the TLS probe asks for a codepoint on every handshake, and enumerating
    seventeen groups used to parse a rule file seventeen times per host.
    """
    with (RULES_DIR / "common.yaml").open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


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
