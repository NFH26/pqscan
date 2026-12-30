"""Where rule files are found and how they are read.

Two kinds of file live in pqc_scan/rules/. A profile (asd_ism.yaml and its companions) holds
one standard's positions. common.yaml holds facts about the wire that no standard changes:
what a TLS group is called, its codepoint, what a real client offers. Keeping the two apart
is what lets a second standard be added without touching the first.
"""
from __future__ import annotations

import contextlib
import copy
import datetime
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from pqc_scan import schema

RULES_DIR = Path(__file__).resolve().parent / "rules"

# A companion file is named by the profile, so the name is checked before it is used: a bare
# file name, nothing that could step out of the rules folder.
_FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# What a profile may be called. The name becomes a file name, is typed on a command line and
# is stored in the scan cache, so it is kept to letters, digits and underscores.
PROFILE_NAME = re.compile(r"^[a-z][a-z0-9_]{1,31}$")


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


@lru_cache(maxsize=8)
def _profile_files_at(signature: tuple[tuple[str, int, int], ...]) -> tuple[Path, ...]:
    found = []
    for path_text, _, _ in signature:
        path = Path(path_text)
        try:
            data = load_yaml(path)
        except (OSError, yaml.YAMLError):
            continue
        if isinstance(data, dict) and isinstance(data.get("profile"), dict):
            found.append(path)
    return tuple(found)


def _profile_files() -> list[Path]:
    """Every YAML file in the rules folder that has a `profile` block, whatever it is called.

    Every engine asks which profiles exist, so the answer is kept until a file in the folder
    is added, removed or changed.
    """
    signature = []
    for path in sorted(RULES_DIR.glob("*.yaml")):
        stat = path.stat()
        signature.append((str(path), stat.st_mtime_ns, stat.st_size))
    return list(_profile_files_at(tuple(signature)))


def available_profiles() -> list[str]:
    """The profiles that can be loaded: a file in the rules folder with a `profile` block
    and a name that follows the name rule.

    This list is the only way a profile is ever reached. A name from a command line, an
    environment variable or a cache file is looked up in it and never turned into a path, so
    no name can read a file outside the rules folder.
    """
    return [path.stem for path in _profile_files() if PROFILE_NAME.fullmatch(path.stem)]


def misnamed_profiles() -> list[str]:
    """Profile files the engine will not load because of what they are called."""
    return [path.name for path in _profile_files() if not PROFILE_NAME.fullmatch(path.stem)]


def _tables(rules: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Every classification table in a profile, base and per level, with where it is."""
    found: list[tuple[str, dict[str, Any]]] = []

    def collect(prefix: str, block: dict[str, Any]) -> None:
        for name in ("key_exchange_groups", "hashes"):
            if isinstance(block.get(name), dict):
                found.append((f"{prefix}{name}", block[name]))
        for section, tables in (
            ("tls", ("symmetric",)),
            ("ssh", ("key_exchange", "host_keys", "ciphers", "macs")),
            ("ipsec", ("encryption", "prf", "integrity", "dh_groups", "signature_hashes")),
        ):
            for table in tables:
                value = (block.get(section) or {}).get(table)
                if isinstance(value, dict):
                    found.append((f"{prefix}{section}.{table}", value))

    collect("", rules)
    for level, overlay in (rules.get("levels") or {}).items():
        collect(f"levels.{level}.", overlay)
    return found


def _semantic_problems(rules: dict[str, Any], scoring: dict[str, Any]) -> list[str]:
    """What the schema cannot see: names that must agree with each other.

    The schema checks shapes and types. This checks that every classification a table uses
    was declared, every readiness state a rule names exists, and every name has its weight.
    A name that is used but never declared would otherwise surface as a KeyError in the
    middle of a scan, or worse, as a rule that silently never matches.
    """
    problems: list[str] = []
    declared = [item["name"] for item in rules["classifications"]]
    names = set(declared)
    if len(names) != len(declared):
        problems.append("classifications: a name is declared twice")
    for item in rules["classifications"]:
        if item.get("role") not in (None, *schema.ROLES):
            problems.append(f"classifications.{item['name']}: role must be one of {list(schema.ROLES)}")
    unknown = [item["name"] for item in rules["classifications"] if item.get("role") == "unknown"]
    if len(unknown) != 1:
        problems.append('classifications: exactly one must have role "unknown"')
    if not declared or rules["classifications"][-1].get("role") != "not_accepted":
        problems.append('classifications: the last (worst) one must have role "not_accepted"')
    if declared and rules["classifications"][0].get("role"):
        problems.append("classifications: the first (best) one cannot have a role")

    states = [item["name"] for item in rules["pq_readiness"]]
    state_names = set(states)
    if len(state_names) != len(states):
        problems.append("pq_readiness: a state is declared twice")
    for item in rules["pq_readiness"]:
        if item["name"] in schema.RESERVED_READINESS:
            problems.append(f"pq_readiness.{item['name']}: this name is reserved for the engine")
        if item["tone"] not in schema.TONES:
            problems.append(f"pq_readiness.{item['name']}: tone must be one of {list(schema.TONES)}")
        for source in item["from"]:
            if source not in names:
                problems.append(f"pq_readiness.{item['name']}.from: {source!r} is not a declared classification")
    if sum(not item["post_quantum"] for item in rules["pq_readiness"]) != 1:
        problems.append("pq_readiness: exactly one state must have post_quantum: false")
    for name in declared:
        owners = [item["name"] for item in rules["pq_readiness"] if name in item["from"]]
        if len(owners) != 1:
            problems.append(
                f"pq_readiness: classification {name!r} must be in exactly one state's `from` list, "
                f"found in {len(owners)}"
            )

    for where, table in _tables(rules):
        allowed = names | ({schema.NO_ENCRYPTION} if where.endswith("tls.symmetric") else set())
        for bucket in sorted(set(table) - allowed):
            problems.append(f"{where}: {bucket!r} is not a declared classification")

    def classified(where: str, value: str) -> None:
        if value not in names:
            problems.append(f"{where}: {value!r} is not a declared classification")

    for prefix, block in [("", rules), *((f"levels.{k}.", v) for k, v in (rules.get("levels") or {}).items())]:
        for algorithm, value in (block.get("public_key_algorithms") or {}).items():
            classified(f"{prefix}public_key_algorithms.{algorithm}", value)
        for index, entry in enumerate(block.get("signature_patterns") or []):
            classified(f"{prefix}signature_patterns[{index}]", entry["classification"])
        for index, entry in enumerate((block.get("ipsec") or {}).get("hybrids") or []):
            classified(f"{prefix}ipsec.hybrids[{index}]", entry["classification"])
        for group, state in ((block.get("ipsec") or {}).get("pq_readiness") or {}).items():
            if state not in state_names:
                problems.append(f"{prefix}ipsec.pq_readiness.{group}: {state!r} is not a declared readiness state")

    for block, entries in rules["remediation"].items():
        for key, entry in entries.items():
            for mark in sorted(set(re.findall(r"\{[^}]*\}", entry["action"] + entry["why"]))):
                if mark != "{suites}" or key not in schema.SUITE_FINDINGS or mark in entry["why"]:
                    problems.append(f"remediation.{block}.{key}: {mark} cannot be filled in here")
    for state in sorted(set(rules["remediation"]["readiness"]) - state_names):
        problems.append(f"remediation.readiness.{state}: not a declared readiness state")

    weights = [("confidentiality.key_exchange", scoring["confidentiality"]["key_exchange"], names),
               ("authentication.signature_algorithm", scoring["authentication"]["signature_algorithm"], names)]
    hash_classes = {
        bucket for where, table in _tables(rules) if where.rpartition(".")[2] == "hashes" for bucket in table
    }
    weights.append(("authentication.hashes", scoring["authentication"]["hashes"], hash_classes))
    if any(where.endswith("ipsec.encryption") for where, _ in _tables(rules)):
        weights.append(("confidentiality.ipsec_encryption",
                        scoring["confidentiality"].get("ipsec_encryption") or {}, names))
    for where, table, needed in weights:
        for missing in sorted(needed - set(table)):
            problems.append(f"scoring {where}: no weight for {missing!r}")
        for extra in sorted(set(table) - names):
            problems.append(f"scoring {where}: {extra!r} is not a declared classification")

    # A cipher outside the best classification is a finding named after its classification,
    # and a finding that is scored needs its weight.
    protocol_weights = scoring["confidentiality"]["protocol"]
    for where, table in _tables(rules):
        if not where.endswith("tls.symmetric"):
            continue
        for bucket in table:
            key = f"symmetric_{bucket.lower()}"
            if bucket not in (declared[0], schema.NO_ENCRYPTION) and bucket in names and key not in protocol_weights:
                problems.append(f"scoring confidentiality.protocol: no weight for {key!r}, which {where} can raise")

    # A check that is on needs what it reads. One that is misspelt would never run.
    def present(tree: dict[str, Any], path: str) -> bool:
        node: Any = tree
        for part in path.split("."):
            if not isinstance(node, dict) or part not in node:
                return False
            node = node[part]
        return True

    for version, suites in ((rules.get("tls") or {}).get("cipher_suites") or {}).items():
        for suite in suites or []:
            if suite not in known_suite_names():
                problems.append(
                    f"tls.cipher_suites.{version}: {suite} is not an IANA cipher suite name in common.yaml"
                )
    for level, overlay in (rules.get("levels") or {}).items():
        for version, suites in ((overlay.get("tls") or {}).get("cipher_suites") or {}).items():
            for suite in suites or []:
                if suite not in known_suite_names():
                    problems.append(
                        f"levels.{level}.tls.cipher_suites.{version}: {suite} is not an IANA cipher suite name in common.yaml"
                    )
    # The DNSSEC lists name numbers as the IANA registries do. A misspelt name would accept
    # nothing, and every signed zone would be a finding.
    dnssec_names = common()["dnssec_names"]
    dnssec_blocks = [("domain.dnssec", (rules.get("domain") or {}).get("dnssec") or {})]
    dnssec_blocks += [(f"levels.{level}.domain.dnssec", (overlay.get("domain") or {}).get("dnssec") or {})
                      for level, overlay in (rules.get("levels") or {}).items()]
    for where, block in dnssec_blocks:
        for key, registry in (("accepted_algorithms", "algorithms"), ("accepted_ds_digests", "ds_digests"),
                              ("accepted_nsec3_hashes", "nsec3_hashes")):
            for name in block.get(key) or []:
                if name not in dnssec_names[registry].values():
                    problems.append(f"{where}.{key}: {name} is not an IANA name in common.yaml (dnssec_names.{registry})")
    hpke_names = common()["hpke_names"]
    ech_blocks = [("domain.ech", (rules.get("domain") or {}).get("ech") or {})]
    ech_blocks += [(f"levels.{level}.domain.ech", (overlay.get("domain") or {}).get("ech") or {})
                   for level, overlay in (rules.get("levels") or {}).items()]
    for where, block in ech_blocks:
        for kind in ("kems", "kdfs", "aeads"):
            for name in block.get(f"accepted_{kind}") or []:
                if name not in hpke_names[kind].values():
                    problems.append(f"{where}.accepted_{kind}: {name} is not an IANA name in common.yaml (hpke_names.{kind})")
    problems += _class_finding_problems(rules, scoring)
    problems += _version_note_problems(scoring)
    controls = rules.get("controls") or {}
    for key in (scoring.get("authentication") or {}).get("domain_finding_points") or {}:
        if key not in controls:
            problems.append(f"scoring authentication.domain_finding_points.{key}: not a finding this profile's controls name")
    for key in (scoring.get("authentication") or {}).get("tls_signature_points") or {}:
        if key not in common()["tls12_signature_schemes"]:
            problems.append(f"scoring authentication.tls_signature_points.{key}: not a scheme in common.yaml (tls12_signature_schemes)")
    tls_blocks = [("tls", rules.get("tls") or {})]
    tls_blocks += [(f"levels.{level}.tls", overlay.get("tls") or {})
                   for level, overlay in (rules.get("levels") or {}).items()]
    for where, block in tls_blocks:
        for name in block.get("new_client_groups") or []:
            if name not in common()["tls_groups"] or not is_post_quantum(name):
                problems.append(f"{where}.new_client_groups: {name} is not a post-quantum group in common.yaml (tls_groups)")
            elif name in common()["default_client_groups"]:
                problems.append(f"{where}.new_client_groups: {name} is in default_client_groups, so every client is asked with it")
    role_tables = [("certificates", rules.get("certificates") or {})]
    role_tables += [(f"levels.{level}.certificates", overlay.get("certificates") or {})
                    for level, overlay in (rules.get("levels") or {}).items()]
    for where, table in role_tables:
        for role in table:
            if role not in schema.CERTIFICATE_ROLES:
                problems.append(f"{where}.{role}: not a certificate role (leaf, intermediate, root)")
    # A misspelt hash here would make every certificate with it a finding, and a misspelt key
    # would leave its certificates not judged.
    strength_tables = [("certificate_hash_strength", rules)]
    strength_tables += [(f"levels.{level}.certificate_hash_strength", overlay)
                        for level, overlay in (rules.get("levels") or {}).items()]
    known_hashes = {str(name).lower() for names in rules["hashes"].values() for name in names or []}
    known_keys = {str(name).lower() for name in rules["public_key_algorithms"]}
    known_keys |= {str(name).lower() for name in common()["group_aliases"].values()}
    for where, block in strength_tables:
        for row, accepted in (block.get("certificate_hash_strength") or {}).items():
            # A row may be for keys of a size and up: "RSA 7680".
            key = re.sub(r" [0-9]+$", "", str(row))
            if str(canonical_group(canonical_key_type(key))).lower() not in known_keys:
                problems.append(f"{where}.{key}: not a key type in public_key_algorithms or a curve in common.yaml")
            for name in accepted or []:
                if str(name).lower() not in known_hashes:
                    problems.append(f"{where}.{row}: {name} is not in the hashes table")
    key_tables = [("certificate_key_strength", rules)]
    key_tables += [(f"levels.{level}.certificate_key_strength", overlay)
                   for level, overlay in (rules.get("levels") or {}).items()]
    for where, block in key_tables:
        for part, entries in (block.get("certificate_key_strength") or {}).items():
            for key in entries or {}:
                if str(canonical_group(canonical_key_type(key))).lower() not in known_keys:
                    problems.append(f"{where}.{part}.{key}: not a key type in public_key_algorithms or a curve in common.yaml")
    size_tables = [("key_sizes", rules.get("key_sizes") or {})]
    size_tables += [(f"levels.{level}.key_sizes", overlay.get("key_sizes") or {})
                    for level, overlay in (rules.get("levels") or {}).items()]
    for where, table in size_tables:
        for algorithm, limits in table.items():
            for role in (limits or {}).get("by_role") or {}:
                if role not in schema.CERTIFICATE_ROLES:
                    problems.append(f"{where}.{algorithm}.by_role.{role}: not a certificate role (leaf, intermediate, root)")
    families = common().get("cipher_families", {})
    for check, state in rules["checks"].items():
        if check not in schema.CHECKS:
            problems.append(f"checks.{check}: the engine has no such check")
            continue
        if state not in schema.SWITCH:
            problems.append(f'checks.{check}: must be "on", "off" or "not_in_standard", in quotes')
            continue
        if state != "on":
            continue
        for path in schema.CHECKS[check].needs:
            if not present(rules, path):
                problems.append(f"checks.{check} is on but the profile has no {path}")
        for path in schema.CHECKS[check].weights:
            if not present(scoring, path):
                problems.append(f"checks.{check} is on but the scoring file has no {path}")
    both = all(rules["checks"].get(check) == "on" for check in ("tls.accepted_suites", "tls.cipher_family"))
    if both and not present(scoring, "confidentiality.protocol.accepted_cipher_not_aes_gcm"):
        problems.append("checks.tls.accepted_suites and checks.tls.cipher_family are on but the scoring file "
                        "has no confidentiality.protocol.accepted_cipher_not_aes_gcm")
    for check, key, protocol in (
        ("tls.cipher_family", "required_cipher_family", "tls"),
        ("ipsec.encryption_family", "required_encryption_family", "ipsec"),
    ):
        family = (rules.get(protocol) or {}).get(key)
        if rules["checks"].get(check) == "on" and family and not (families.get(family) or {}).get(protocol):
            problems.append(
                f"{protocol}.{key}: {family!r} is not a cipher family common.yaml defines for {protocol}"
            )

    for item in rules["pq_readiness"]:
        if item.get("finding_only_for") is not None and not item.get("finding"):
            problems.append(f"pq_readiness.{item['name']}: finding_only_for is set and finding is not")
    state_findings = {item["finding"] for item in rules["pq_readiness"] if item.get("finding")}
    for key in sorted(set(scoring["confidentiality"].get("informational") or {}) - state_findings):
        # A weight for a finding nothing raises is a typo, and the note would silently
        # carry no weight.
        problems.append(
            f"scoring confidentiality.informational.{key}: no readiness state raises this finding"
        )

    none_family = (rules.get("ipsec") or {}).get("integrity_none_only_with")
    if none_family and not (families.get(none_family) or {}).get("ipsec"):
        # An unknown family has no words to look for, so every transform would be "in" it
        # and the rule would never fire. A misspelling must stop the load, not pass quietly.
        problems.append(
            f"ipsec.integrity_none_only_with: {none_family!r} is not a cipher family common.yaml defines for ipsec"
        )

    # Milestones and their weights go together. A date with no weight would be charged
    # nothing; a weight with no date would never be charged. Either is a mistake.
    dates = rules["profile"].get("milestones") or {}
    charges = scoring["authentication"].get("certificate_outlives") or {}
    for milestone, value in dates.items():
        try:
            datetime.date.fromisoformat(value)
        except ValueError:
            problems.append(f"profile.milestones.{milestone}: {value!r} is not a date written YYYY-MM-DD")
    for milestone in sorted(set(dates) - set(charges)):
        problems.append(f"scoring authentication.certificate_outlives: no entry for milestone {milestone!r}")
    for milestone in sorted(set(charges) - set(dates)):
        problems.append(f"scoring authentication.certificate_outlives.{milestone}: the profile has no such milestone")

    levels = scoring["readiness_band"]["levels"]
    if sorted(levels) != [0, 1, 2, 3, 4, 5]:
        problems.append("scoring readiness_band.levels: must be exactly 0 to 5")
    for band, rule in levels.items():
        for state in rule.get("requires_readiness") or []:
            if state not in state_names:
                problems.append(f"scoring readiness_band.levels.{band}: {state!r} is not a declared readiness state")
    return problems


def default_profile() -> str:
    """The profile used when nothing chooses one. Named in common.yaml, not in code."""
    return str(common()["default_profile"])


def profile_blocks() -> dict[str, dict[str, Any]]:
    """Each installed profile's `profile` block, by name.

    Read without loading the whole profile, because choosing a profile needs only its title,
    aliases and domain hints, and has to work even when another profile is broken.
    """
    blocks: dict[str, dict[str, Any]] = {}
    for name in available_profiles():
        block = load_yaml(RULES_DIR / f"{name}.yaml").get("profile") or {}
        blocks[name] = block if isinstance(block, dict) else {}
    return blocks


def resolve_name(value: str) -> str:
    """The profile a name or alias refers to.

    A name that is not an installed profile or one of its aliases is an error. It is never
    quietly replaced by another profile: a scan the user meant for one standard must not come
    back judged by a different one.
    """
    wanted = str(value).strip().lower()
    blocks = profile_blocks()
    if wanted in blocks:
        return wanted
    owners = [
        name for name, block in blocks.items()
        if wanted in {str(alias).lower() for alias in block.get("aliases") or []}
    ]
    if len(owners) == 1:
        return owners[0]
    known = ", ".join(
        name + (f" (or {', '.join(block.get('aliases') or [])})" if block.get("aliases") else "")
        for name, block in blocks.items()
    )
    problem = "is an alias of more than one profile" if owners else "is not an installed profile"
    raise ProfileError(f"{value!r} {problem}. Installed: {known or 'none'}")


def hinted_profile(hostnames: list[str]) -> tuple[str, str] | None:
    """The profile every target's top-level domain points to, with that domain, or None.

    A hint, used only when the user chose nothing. It applies only when all targets agree:
    one host under another domain, or under none, and there is no hint at all. A standard
    follows the organisation, so a mixed list says nothing clear about which one applies.
    """
    by_tld: dict[str, str] = {}
    for name, block in profile_blocks().items():
        for hint in block.get("tld_hints") or []:
            label = str(hint).strip().strip(".").lower()
            by_tld.setdefault(label, name)
            # An internationalised domain may arrive in either spelling.
            with contextlib.suppress(UnicodeError):
                by_tld.setdefault(label.encode("idna").decode("ascii"), name)
    found: set[tuple[str, str]] = set()
    for hostname in hostnames:
        host = str(hostname).strip().strip(".").lower()
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld not in by_tld:
            return None
        found.add((by_tld[tld], tld))
    if len({name for name, _ in found}) != 1:
        return None
    name = next(iter(found))[0]
    return name, sorted(tld for _, tld in found)[0]


def load_profile(name: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """A profile's rules and its scoring weights, both checked.

    `name` must be one of available_profiles(). It is compared with that list and only then
    used, so `../../x`, an absolute path or a name out of a tampered cache file is refused
    before any file is opened.
    """
    installed = available_profiles()
    if not isinstance(name, str) or name not in installed:
        raise ProfileError(
            f"{name!r} is not an installed profile. Installed: {', '.join(installed) or 'none'}"
        )
    rules = read_checked(RULES_DIR / f"{name}.yaml", "PROFILE")
    # The cache stores profile.name and a later report reloads by it, so the two must agree.
    if rules["profile"]["name"] != name:
        raise ProfileError(
            f"{name}.yaml says profile.name is {rules['profile']['name']!r}; it must be {name!r}, "
            f"the same as the file name"
        )
    spec = rules["profile"]["spec"]
    if spec not in schema.SPEC_VERSIONS:
        raise ProfileError(
            f"profile '{name}' follows contract version {spec!r}; this engine reads "
            f"{', '.join(schema.SPEC_VERSIONS)}"
        )
    scoring = read_checked(companion_path(rules["profile"], "scoring"), "SCORING")
    problems = _semantic_problems(rules, scoring)
    if problems:
        more = f" (and {len(problems) - 5} more)" if len(problems) > 5 else ""
        raise ProfileError(f"profile '{name}' cannot be loaded: {'; '.join(problems[:5])}{more}")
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


def risk_score_legend() -> str:
    """The shared explanation of risk scores, for every report format."""
    return str(common()["risk_score_legend"])


@dataclass(frozen=True)
class DomainRowWords:
    """How reports name a domain row, for the domain checks one profile runs."""

    label: str      # "Email/web", or "HSTS" for a profile that checks nothing else
    lower: str      # the label inside a sentence: "email/web", "HSTS"
    legend: str     # what the terminal legend says of the row
    checked: str    # what the row checked, for "checked only ..."


def domain_row_words(checks_on: Iterable[str] | None = None) -> DomainRowWords:
    """Name a domain row after the domain checks that run.

    `checks_on` is the profile's checks that are on. None means every domain check, which is
    what a report of a profile this install does not have falls back to. A row is named by
    its groups when checks from more than one group run ("Email/web/DNS"), and by the checks
    themselves when they all sit in one group ("HSTS"), or when no group runs more than one
    ("HSTS, DNSSEC"), so a pass on one check is never worded as a pass on email or the web.
    """
    words = common()["domain_rows"]
    every = [check for checks in words["groups"].values() for check in checks]
    running = [check for check in every if checks_on is None or check in set(checks_on)]
    groups = [name for name, checks in words["groups"].items() if any(check in running for check in checks)]
    one_each = all(
        sum(check in running for check in checks) <= 1 for checks in words["groups"].values()
    )
    if len(groups) > 1 and one_each:
        label = ", ".join(str(words["names"][check]) for check in running)
        return DomainRowWords(label=label, lower=label, legend=str(words["one_group"]["legend"]), checked=label)
    if len(groups) != 1:
        # More than one group, or no domain check at all, where no domain row is produced.
        shown = groups or list(words["groups"])
        label = "/".join(str(name) for name in shown)
        return DomainRowWords(
            label=label, lower=label[:1].lower() + label[1:],
            legend=str(words["several_groups"]["legend"]), checked=str(words["several_groups"]["checked"]),
        )
    label = ", ".join(str(words["names"][check]) for check in running)
    return DomainRowWords(label=label, lower=label, legend=str(words["one_group"]["legend"]), checked=label)


def domain_result(failures: int, not_observed: int, notes: int = 0) -> tuple[str, str]:
    """The words after a domain row's name, and what they say: "ok", "issues" or
    "not_observed". A row with a check not observed never reads "ok"; failures come first.
    A row with notes and nothing else wrong reads "ok, 1 note": still ok, and the notes are
    not hidden behind the word."""
    words = common()["domain_rows"]["results"]
    if not failures and not not_observed:
        if notes:
            return f"{words['ok']}, {notes} {words['note'] if notes == 1 else words['notes']}", "ok"
        return str(words["ok"]), "ok"

    parts = []
    if failures:
        parts.append(f"{failures} {words['issue'] if failures == 1 else words['issues']}")
    if not_observed:
        parts.append(f"{not_observed} {words['not_observed']}")
    if notes:
        parts.append(f"{notes} {words['note'] if notes == 1 else words['notes']}")
    return ", ".join(parts), "issues" if failures else "not_observed"


def partly_observed(not_observed: Iterable[str], score: str) -> bool:
    """Whether a row whose checks `not_observed` were not observed has `score`
    ("confidentiality" or "authentication") only partly observed (common.yaml,
    partly_observed). A check in `neither` counts against no score; one listed nowhere counts
    against both."""
    table = common()["partly_observed"]
    other = "authentication" if score == "confidentiality" else "confidentiality"
    return any(
        check in table[score] or (check not in table[other] and check not in table["neither"])
        for check in not_observed
    )


def partly_observed_words(key: str, n: int) -> str:
    """The summary's words for partly observed rows: "partly" or "over", with the number."""
    return str(common()["partly_observed"]["words"][key]).format(n=n)


def tls_group_codepoints() -> dict[str, int]:
    """TLS group name -> IANA codepoint, in the order the capability probe tries them."""
    return {str(name): int(str(code), 16) for name, code in common()["tls_groups"].items()}


def tls_group_names_for_version(names: Iterable[str], version: str) -> list[str]:
    """Filter out groups whose registered protocol list excludes this version."""
    protocols = common().get("tls_group_protocols") or {}
    return [
        str(name) for name in names
        if name not in protocols or version in protocols[name]
    ]


def tls12_signature_scheme_codepoints() -> dict[str, int]:
    """TLS 1.2 signature scheme name -> IANA codepoint, from common.yaml."""
    return {
        str(name): int(str(code), 16)
        for name, code in common()["tls12_signature_schemes"].items()
    }


def tls12_signature_scheme_offer() -> list[int]:
    """The TLS 1.2 signature schemes the raw ClientHello offers, in common.yaml order."""
    codes = tls12_signature_scheme_codepoints()
    names = [str(name) for name in common()["tls12_signature_scheme_offer"]]
    unknown = sorted(set(names) - set(codes))
    if unknown:
        raise ProfileError(
            "common.yaml tls12_signature_scheme_offer names unknown schemes: " + ", ".join(unknown)
        )
    return [codes[name] for name in names]


def tls12_signature_scheme_name(codepoint: int) -> str | None:
    """The common IANA name for a TLS 1.2 signature scheme codepoint, or None if unknown."""
    return next(
        (name for name, code in tls12_signature_scheme_codepoints().items() if code == codepoint),
        None,
    )


def canonical_group(name: str | None) -> str | None:
    """The one name a group or curve goes by, however it was spelled.

    The same curve has several names: a TLS group registry says secp521r1, NIST says P-521,
    OpenSSL says prime256v1 for another. common.yaml's group_aliases maps every spelling to
    the name profiles use. A key exchange group has always gone through it. A certificate's
    curve had not, so the same curve had one name as a group and another in a certificate,
    and a rule written with one never matched the other. A name with no alias is returned
    as it came.
    """
    if not name:
        return name
    return str(common()["group_aliases"].get(name.strip().lower(), name))


def canonical_key_type(name: str | None) -> str | None:
    """The one name a kind of public key goes by, however it was spelled.

    A certificate this tool reads names its key by type: RSA, ECDSA. OpenSSL calls the same
    keys rsaEncryption, rsassaPss and id-ecPublicKey. common.yaml's key_type_aliases maps
    those spellings to the name profiles use, so an RSA key is judged as RSA whatever it was
    called on the way in. A name with no alias is returned as it came.
    """
    if not name:
        return name
    return str(common()["key_type_aliases"].get(name.strip().lower(), name))


def sarif_category(name: str) -> str | None:
    """The category one profile's SARIF run carries on a code scanning dashboard, or None for
    a profile common.yaml lists under sarif.no_category."""
    if name in common()["sarif"]["no_category"]:
        return None
    return f"pqscan/{name}/"


SARIF_LEVELS = ("error", "warning", "note", "none")


def sarif_also_breach() -> list[str]:
    """Breaches no band rule names, because the band reads the same fact another way."""
    return [str(key) for key in common()["sarif"]["also_breach"]]


def sarif_level(kind: str) -> str:
    """The SARIF level of a finding of this kind: breach, finding, note or not_observed,
    from common.yaml. A level SARIF does not have stops here, not on a dashboard."""
    level = str(common()["sarif"]["levels"][kind])
    if level not in SARIF_LEVELS:
        raise ProfileError(
            f"common.yaml sarif.levels.{kind}: {level!r} is not a SARIF level ({', '.join(SARIF_LEVELS)})"
        )
    return level


def selftest_excuses() -> dict[str, tuple[tuple[str, ...], tuple[str, ...]]]:
    """What a self-test case is excused from on a row that says it did not observe something:
    for each such observation, the `expect` keys and the finding patterns, from common.yaml.
    A key that is not an expectation a case can have stops here, so a typo never excuses
    nothing in silence."""
    excuses = {}
    for name, block in common()["selftest"].items():
        keys = tuple(str(key) for key in block["expectations"])
        unknown = sorted(set(keys) - set(schema.SELFTEST_EXPECT))
        if unknown:
            raise ProfileError(
                f"common.yaml selftest.{name}.expectations: {', '.join(unknown)} "
                "is not an expectation a self-test case can have"
            )
        excuses[str(name)] = (keys, tuple(str(pattern) for pattern in block["findings"]))
    return excuses


def resolver_checks() -> dict[str, dict[str, Any]]:
    """Records some resolvers hide, each with the question that shows whether this resolver
    returns them (common.yaml, resolver_checks). A record type PQScan cannot ask for stops
    here, so a typo never turns a check into one that always fails."""
    from pqc_scan.dns_client import TYPES
    checks = common()["resolver_checks"]
    for name, check in checks.items():
        if check["type"] not in TYPES:
            raise ProfileError(
                f"common.yaml resolver_checks.{name}: type {check['type']!r} is not one of {', '.join(TYPES)}"
            )
    return checks


def dnssec_state_words(state: str) -> str:
    """How a report states a zone's DNSSEC (common.yaml, dnssec_states)."""
    return str(common()["dnssec_states"][state])


def no_system_resolver() -> str:
    """What a DNS check reads when there is no resolver to ask (common.yaml)."""
    return str(common()["no_system_resolver"])


def dnssec_name(table: str, number: int) -> str:
    """The IANA name of a DNSSEC number (common.yaml, dnssec_names): an algorithm, a DS digest
    type or an NSEC3 hash. A number the table does not have is "number N", which no profile
    accepts by name."""
    return str(common()["dnssec_names"][table].get(str(number), f"number {number}"))


def hpke_name(table: str, number: int) -> str:
    """The IANA name of an HPKE identifier (common.yaml, hpke_names): a KEM, KDF or AEAD. One the
    table does not have is "number 0xNNNN", which no profile accepts by name."""
    code = f"0x{number:04X}"
    return str(common()["hpke_names"][table].get(code, f"number {code}"))


def hpke_known(table: str, number: int) -> bool:
    """Does common.yaml's hpke_names table have this identifier? One it does not have is not
    known to be anything, classical or post-quantum."""
    return f"0x{number:04X}" in common()["hpke_names"][table]


def provisional_references(profile_block: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """References the standard has published that its machine-readable list does not have yet,
    each with the document and page it is cited from (profile.references.provisional)."""
    return dict(profile_block["references"].get("provisional") or {})


def live_selftest_min_reached() -> float:
    """The share of a profile's live self-test cases that must reach their endpoint before a
    release goes ahead, from common.yaml, as a decimal (0.75 is 75%). A value that is not
    above 0 and at most 1 stops here."""
    value = float(common()["release"]["live_selftest_min_reached"])
    if not 0 < value <= 1:
        raise ProfileError(
            f"common.yaml release.live_selftest_min_reached: {value:g} is not above 0 and at most 1 "
            "(0.75 is 75%)"
        )
    return value


def simple_view_text(key: str) -> str:
    """A phrase of the simple view, from common.yaml."""
    return str(common()["simple_view"][key])


def key_exchange_note() -> str:
    """What the simple view says beside the key exchange step of a band 4 row."""
    return str(common()["simple_view"]["key_exchange_note"])


def default_client_groups() -> list[str]:
    """The groups a real client offers, in its order."""
    return [str(name) for name in common()["default_client_groups"]]


def suite_key_exchange(suite: str | None, tls_version: str | None) -> tuple[str, str | None] | None:
    """What a TLS 1.2 or earlier cipher suite says about the key exchange: (kind, group).

    The group is the name profiles classify, where the kind alone settles it, and None where
    it has to be measured. Returns None when the suite says nothing: TLS 1.3, where the key
    exchange is negotiated apart from the suite, or no suite at all.
    """
    if not suite or not tls_version or tls_version == "TLSv1.3":
        return None
    lowered = suite.strip().lower()
    for entry in common()["tls_suite_key_exchange"]:
        if re.search(str(entry["pattern"]), lowered):
            return str(entry["kind"]), (str(entry["group"]) if entry.get("group") else None)
    return None


def tls12_dhe_suites() -> list[int]:
    """Codepoints of the TLS 1.2 DHE suites offered to read a server's DH modulus."""
    return [int(str(code), 16) for code in common()["tls12_dhe_suites"]]


def tls12_fallback_suites() -> dict[int, str]:
    """Codepoint to OpenSSL name, in offer order, for the TLS 1.2 suites tried in a raw
    ClientHello when the normal handshake is refused."""
    return {int(str(entry["code"]), 16): str(entry["name"]) for entry in common()["tls12_fallback_suites"]}


def _classes_used(rules: dict[str, Any], table: str) -> set[str]:
    """The classifications a table puts at least one algorithm in, at the base or any level."""
    # The groups a TLS server accepts are judged by the table of the group it picks.
    table = "key_exchange_groups" if table == "tls.accepted_groups" else table
    used: set[str] = set()
    for view in [rules, *(rules.get("levels") or {}).values()]:
        node: Any = view
        for part in table.split("."):
            node = (node or {}).get(part) if isinstance(node, dict) else None
        if isinstance(node, list):                       # signature_patterns
            used |= {str(item.get("classification")) for item in node if isinstance(item, dict)}
        elif isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, list):              # classification -> names
                    if value:
                        used.add(str(key))
                else:                                    # name -> classification
                    used.add(str(value))
    return used


def _class_finding_problems(rules: dict[str, Any], scoring: dict[str, Any]) -> list[str]:
    """What is wrong with a profile's class_findings block and the weights given for it."""
    problems: list[str] = []
    declared = {item["name"] for item in rules["classifications"]}
    raised: set[str] = set()
    for table, by_class in (rules.get("class_findings") or {}).items():
        if table not in schema.CLASS_FINDING_TABLES:
            problems.append(f"class_findings.{table}: not a table findings can be attached to")
            continue
        used = _classes_used(rules, table)
        for classification, keys in (by_class or {}).items():
            if classification not in declared:
                problems.append(f"class_findings.{table}.{classification}: not a classification of this profile")
            elif classification not in used:
                problems.append(
                    f"class_findings.{table}.{classification}: the table puts no algorithm in this class at any level, "
                    "so the finding could never be raised"
                )
            raised |= {str(key) for key in keys or []}
    for side in ("confidentiality", "authentication"):
        for key in sorted(set((scoring.get(side) or {}).get("class_findings") or {}) - raised):
            problems.append(f"scoring {side}.class_findings.{key}: no class_findings entry raises this finding")
    # A note is something the standard accepts. So it may not cost points and may not move a
    # band, and a profile that says both "note" and "penalty" for one finding stops here.
    band = scoring.get("readiness_band") or {}
    moves_a_band = {str(key) for key in band.get("disqualifiers") or []}
    for level in (band.get("levels") or {}).values():
        moves_a_band |= {str(key) for key in (level or {}).get("blocked_by_findings") or []}
    for key in rules.get("class_finding_notes") or []:
        if key not in raised:
            problems.append(f"class_finding_notes.{key}: no class_findings entry raises this finding")
        for side in ("confidentiality", "authentication"):
            if key in ((scoring.get(side) or {}).get("class_findings") or {}):
                problems.append(
                    f"class_finding_notes.{key}: a note has no points, and scoring {side}.class_findings gives it some"
                )
        if key in moves_a_band:
            problems.append(f"class_finding_notes.{key}: a note moves no band, and readiness_band names it")
    return problems


def _version_note_problems(scoring: dict[str, Any]) -> list[str]:
    """An accepted older TLS version with no weight is a note, and a note moves no band."""
    key = "unapproved_tls_version_accepted"
    if key in scoring["confidentiality"]["protocol"]:
        return []
    band = scoring.get("readiness_band") or {}
    named = {str(item) for item in band.get("disqualifiers") or []}
    for level in (band.get("levels") or {}).values():
        named |= {str(item) for item in (level or {}).get("blocked_by_findings") or []}
    if key not in named:
        return []
    return [f"{key}: without a weight under confidentiality.protocol it is a note, and readiness_band names it"]


def suite_iana_name(suite: str | None) -> str | None:
    """The IANA name of a cipher suite, whichever way it was reported, or None when the name
    is not one this tool knows.

    A completed handshake below TLS 1.3 reports OpenSSL's name (ECDHE-RSA-AES128-GCM-SHA256);
    the raw probes and TLS 1.3 report the IANA name already. A profile lists IANA names.
    """
    if not suite:
        return None
    known = _suite_names()
    return known.get(str(suite).strip().upper())


def _suite_names() -> dict[str, str]:
    """Every spelling of a suite, in upper case, to its IANA name. Built from common.yaml on
    each call, so it follows that file's cache and needs none of its own."""
    table = common()
    names = {str(openssl).upper(): str(iana) for openssl, iana in table["tls_suite_names"].items()}
    names.update({str(iana).upper(): str(iana) for iana in table["tls_suite_names"].values()})
    names.update({str(iana).upper(): str(iana) for iana in table["tls13_suites"]})
    return names


def suite_uses_cbc(suite: str | None) -> bool:
    """Is this a CBC suite? Read from its IANA name, which says so for every CBC suite."""
    return "_CBC_" in (suite_iana_name(suite) or "")


def known_suite_names() -> set[str]:
    """Every IANA cipher suite name a profile may list."""
    return set(_suite_names().values())


def finite_field_group_bits() -> dict[str, int]:
    """Named finite-field DH group, in lower case, to its modulus size in bits."""
    return {str(name).lower(): int(bits) for name, bits in common()["finite_field_group_bits"].items()}


def safe_prime_digests() -> frozenset[str]:
    """SHA-256 digests of the named DH groups' primes, all of them safe primes."""
    return frozenset(str(digest) for digest in common()["safe_primes"].values())


# How a finite-field DH group with no name is written: the server's own prime, by its size.
MEASURED_DHE = re.compile(r"dhe-(\d+)")


def measured_dhe_name(bits: int) -> str:
    return f"dhe-{bits}"


def cipher_family_tokens(family: str, protocol: str) -> list[str]:
    """The tokens a cipher's name must all contain to belong to a family, for one protocol."""
    return [str(token) for token in (common()["cipher_families"].get(family) or {}).get(protocol) or []]


def is_aead_transform(name: str | None) -> bool:
    """Does this IKEv2 encryption transform protect integrity itself?"""
    return any(str(marker) in (name or "") for marker in common()["ipsec_aead_markers"])


def certificate_algorithm(oid: str) -> tuple[str, str | None] | None:
    """The name of a certificate signature or key algorithm by its dotted OID, and the hash
    its signatures name, from common.yaml (certificate_algorithms). None for an OID not there."""
    entry = common()["certificate_algorithms"].get(oid)
    if entry is None:
        return None
    return str(entry["name"]), (str(entry["hash"]) if entry.get("hash") else None)


def is_composite_signature(name: str) -> bool:
    """Is this a composite ML-DSA algorithm of RFC 10073, by its name in certificate_algorithms?
    Its key and its signatures share one OID, and so one name."""
    wanted = name.strip().lower()
    return wanted.startswith("mldsa") and any(
        str(entry["name"]).lower() == wanted for entry in common()["certificate_algorithms"].values()
    )


def post_quantum_signature_keys() -> set[str]:
    """Certificate key types that are post-quantum signature algorithms, in upper case."""
    return {str(name).upper() for name in common()["post_quantum_signature_keys"]}


def is_post_quantum(name: str | None) -> bool:
    """Is this key exchange post-quantum or a post-quantum hybrid, whatever a standard thinks
    of it?

    A fact about the algorithm, read off its name. Classifying it is the profile's job.
    """
    lowered = (name or "").lower()
    return any(str(marker).lower() in lowered for marker in common()["post_quantum_markers"])
