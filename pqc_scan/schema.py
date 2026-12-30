"""What a rule file may contain, and a reader that refuses anything else.

Three failures this exists to stop, all of which have happened or nearly happened here:

- A bare `null` in a cipher list parsed as nothing at all and silently switched off the
  no-encryption check. So every value is type-checked, and a name must be a string.
- A misspelt key is read by nobody. The rule it was meant to set never runs and nothing
  says so. So a key this file does not list stops the load.
- A key written twice: YAML keeps the last one without a word. So a repeated key stops the
  load too.

The check works on the parsed YAML nodes, not on the loaded data, because only the nodes
still know which line a value is on and whether it was written in quotes.

Types stop the load (`problems`). Quoting is a writing rule, checked offline (`unquoted`): a
string that happens to be safe without quotes today is one edit away from `no` or `1.2`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

STR, INT, NUM, BOOL = "string", "whole number", "number", "true or false"

_TAGS = {
    "tag:yaml.org,2002:str": STR,
    "tag:yaml.org,2002:int": INT,
    "tag:yaml.org,2002:float": "decimal number",
    "tag:yaml.org,2002:bool": BOOL,
    "tag:yaml.org,2002:null": "null",
    "tag:yaml.org,2002:timestamp": "date",
}


@dataclass(frozen=True)
class Struct:
    """A mapping with a fixed set of keys. The keys are this file format's own words."""

    required: dict[str, Any]
    optional: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Map:
    """A mapping whose keys are names from the standard: algorithms, findings, levels."""

    value: Any
    key: str = STR


@dataclass(frozen=True)
class Seq:
    item: Any


@dataclass(frozen=True)
class Found:
    """One thing wrong with a rule file: where it is and what to do about it."""

    file: str
    line: int
    path: str
    message: str
    # Where the offending scalar sits in the text, so a tool can fix it in place.
    start: int = -1
    end: int = -1

    def __str__(self) -> str:
        return f"{self.file}:{self.line} {self.path}: {self.message}"


@dataclass
class Report:
    problems: list[Found] = field(default_factory=list)
    unquoted: list[Found] = field(default_factory=list)
    verify_marks: int = 0


def _kind(node: yaml.Node) -> str:
    if isinstance(node, yaml.MappingNode):
        return "mapping"
    if isinstance(node, yaml.SequenceNode):
        return "list"
    return _TAGS.get(node.tag, node.tag)


def _fits(found: str, wanted: str) -> bool:
    if wanted == NUM:
        return found in (INT, "decimal number")
    return found == wanted


class _Walker:
    def __init__(self, file: str):
        self.file = file
        self.report = Report()

    def _problem(self, node: yaml.Node, path: str, message: str) -> None:
        self.report.problems.append(Found(self.file, node.start_mark.line + 1, path, message))

    def scalar(self, node: yaml.Node, wanted: str, path: str) -> None:
        found = _kind(node)
        if not isinstance(node, yaml.ScalarNode) or not _fits(found, wanted):
            shown = f" ({node.value!r})" if isinstance(node, yaml.ScalarNode) else ""
            hint = " Put it in quotes." if wanted == STR and isinstance(node, yaml.ScalarNode) else ""
            self._problem(node, path, f"expected a {wanted}, found a {found}{shown}.{hint}")
            return
        if wanted == STR and node.style is None:
            self.report.unquoted.append(Found(
                self.file, node.start_mark.line + 1, path, f"{node.value!r} is not quoted",
                node.start_mark.index, node.end_mark.index,
            ))

    def walk(self, node: yaml.Node, schema: Any, path: str) -> None:
        if isinstance(schema, str):
            self.scalar(node, schema, path)
        elif isinstance(schema, Seq):
            if not isinstance(node, yaml.SequenceNode):
                self._problem(node, path, f"expected a list, found a {_kind(node)}")
                return
            for index, item in enumerate(node.value):
                self.walk(item, schema.item, f"{path}[{index}]")
        elif isinstance(schema, (Struct, Map)):
            if not isinstance(node, yaml.MappingNode):
                self._problem(node, path, f"expected a mapping, found a {_kind(node)}")
                return
            self.mapping(node, schema, path)
        else:  # pragma: no cover - a mistake in a schema below, not in a rule file
            raise TypeError(f"bad schema at {path}: {schema!r}")

    def mapping(self, node: yaml.MappingNode, schema: Struct | Map, path: str) -> None:
        seen: set[str] = set()
        for key_node, value_node in node.value:
            where = f"{path}.{key_node.value}" if path else str(key_node.value)
            if not isinstance(key_node, yaml.ScalarNode):
                self._problem(key_node, path, "a key must be a single value")
                continue
            if key_node.value in seen:
                self._problem(key_node, where, "this key is written twice; YAML would keep only the last")
                continue
            seen.add(key_node.value)
            if isinstance(schema, Map):
                self.scalar(key_node, schema.key, where)
                self.walk(value_node, schema.value, where)
                continue
            known = schema.required.get(key_node.value, schema.optional.get(key_node.value))
            if known is None:
                self._problem(key_node, where, "unknown key; nothing reads it, so it would do nothing")
                continue
            self.walk(value_node, known, where)
        if isinstance(schema, Struct):
            for missing in sorted(set(schema.required) - seen):
                self._problem(node, f"{path}.{missing}" if path else missing, "required, but missing")


def check_file(path: Path, schema: Any) -> Report:
    """Check one rule file against its schema. Never raises on bad content: it reports it."""
    walker = _Walker(path.name)
    text = path.read_text(encoding="utf-8")
    try:
        root = yaml.compose(text)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        walker.report.problems.append(Found(
            path.name, (mark.line + 1) if mark else 1, "", f"not valid YAML: {getattr(error, 'problem', error)}"
        ))
        return walker.report
    if root is None:
        walker.report.problems.append(Found(path.name, 1, "", "the file is empty"))
        return walker.report
    walker.walk(root, schema, "")
    # `verify:` in a comment marks a reading of unclear text. Counted so none is forgotten.
    walker.report.verify_marks = sum(
        "verify:" in line.split("#", 1)[1] for line in text.splitlines() if "#" in line
    )
    return walker.report


# --------------------------------------------------------------------------------------
# The schemas. docs/profile-spec.md describes these in words; this is the enforced copy.
# --------------------------------------------------------------------------------------

# Classification name -> the algorithms in it.
TABLE = Map(Seq(STR))
_ADVICE = Struct(
    {"priority": INT, "effort": STR, "action": STR, "why": STR},
    # leads: shown before all other advice, whatever the number of hosts.
    {"replaces_readiness": BOOL, "leads": BOOL},
)

_TLS = Struct({}, {
    "approved_versions": Seq(STR),
    "required_cipher_family": STR,
    "symmetric": TABLE,
    # TLS 1.2 ServerKeyExchange signature scheme -> profile classification.
    "signature_schemes": TABLE,
    # Post-quantum groups the profile's advice asks for and today's browsers do not offer. Where a
    # server supports one and gives an ordinary client a classical group, the scan asks which it
    # picks for a client that offers it.
    "new_client_groups": Seq(STR),
    # TLS version -> the cipher suites accepted on it, by IANA name. A version with no list
    # has no accepted suite. Read by the check tls.cipher_suites.
    "cipher_suites": Map(Seq(STR)),
})
_SSH = Struct({}, {
    "approved_protocol_versions": Seq(STR),
    "ignore": Seq(STR),
    "key_exchange": TABLE,
    "host_keys": TABLE,
    "ciphers": TABLE,
    "macs": TABLE,
    # Key exchange method -> why the scan cannot tell how strong it is. A method here is
    # still classified by `key_exchange`. An endpoint that offers it also lists
    # `ssh_key_exchange_strength` as not observed, so a limit the scan could not check is
    # never read as met.
    "not_measured": Map(STR),
})
_IPSEC = Struct({}, {
    "approved_versions": Seq(INT),
    "required_encryption_family": STR,
    # The one cipher family beside which integrity NONE is accepted, where the standard
    # names one. Without this key, NONE is accepted beside any AEAD transform.
    "integrity_none_only_with": STR,
    "not_observable": Map(STR),
    # D-H group name -> readiness state, where the classifications cannot say it.
    "pq_readiness": Map(STR),
    "encryption": TABLE,
    "prf": TABLE,
    "integrity": TABLE,
    "dh_groups": TABLE,
    # The hashes a gateway may allow in signatures, by their names in the IANA registry.
    "signature_hashes": TABLE,
    # How a hybrid of a D-H group and an additional key exchange (RFC 9370) is judged: the first
    # rule that has both. One without `groups` holds for every group.
    "hybrids": Seq(Struct({"kems": Seq(STR), "classification": STR}, {"groups": Seq(STR)})),
})

# The domain checks that have rules beyond on and off.
_DOMAIN = Struct({}, {
    # domain.dnssec. `required`: an unsigned zone is a breach (true) or a note (false). The
    # accepted lists, where the standard has them, name each number as the IANA registry does
    # (common.yaml, dnssec_names); a zone that publishes anything else is a finding.
    "dnssec": Struct({"required": BOOL}, {
        "accepted_algorithms": Seq(STR),
        "accepted_ds_digests": Seq(STR),
        "accepted_nsec3_hashes": Seq(STR),
    }),
    # domain.ech: the HPKE algorithms an ECH config may offer, named as the IANA HPKE registry
    # names them (common.yaml, hpke_names). A table left out is not judged.
    # `post_quantum_required`: configs whose KEMs are all classical are a breach (true) or a
    # note (false). Left out, they are not judged.
    "ech": Struct({}, {
        "accepted_kems": Seq(STR), "accepted_kdfs": Seq(STR), "accepted_aeads": Seq(STR),
        "post_quantum_required": BOOL,
    }),
})

# The tables a profile holds, and so the tables a level may replace. Each is optional here;
# PROFILE below says which ones the base profile must have.
_TABLES: dict[str, Any] = {
    "key_exchange_groups": TABLE,
    "public_key_algorithms": Map(STR),
    "signature_patterns": Seq(Struct({"pattern": STR, "classification": STR})),
    "hashes": TABLE,
    "key_sizes": Map(Struct({}, {
        "minimum_bits": INT, "preferred_bits": INT, "preferred_curve": STR,
        # The smallest public exponent an RSA key may have.
        "minimum_exponent": INT,
        # Certificate role -> a minimum for that role, where it differs from the one above.
        "by_role": Map(Struct({}, {"minimum_bits": INT})),
    })),
    # Certificate role (leaf, intermediate, root) -> the limits on certificates in that role.
    # Certificate role (CERTIFICATE_ROLES) -> the limits for a certificate in that role.
    "certificates": Map(Struct({}, {
        "allowed_curves": Seq(STR), "max_days": INT,
        # Key types a certificate in this role may not have, named as public_key_algorithms
        # names them. For a rule that holds for one role only.
        "not_accepted_key_types": Seq(STR),
    })),
    # The key that signed a certificate (a curve for an elliptic-curve key, the key type for
    # any other) -> the hashes strong enough for it. A key not listed is not judged.
    "certificate_hash_strength": Map(Seq(STR)),
    # Key strengths in bits, to hold a signing key against the key it signs: `curves` by curve
    # name, and `sizes` by key type, then key size -> strength from that size up. A key in
    # neither is not judged.
    "certificate_key_strength": Struct({}, {"curves": Map(INT), "sizes": Map(Map(INT, key=INT))}),
    "tls": _TLS,
    "ssh": _SSH,
    "ipsec": _IPSEC,
    "domain": _DOMAIN,
}
_REQUIRED_TABLES = ("key_exchange_groups", "public_key_algorithms", "signature_patterns", "hashes")

# Inside these blocks a level replaces one key at a time (one table); every other block is
# replaced whole. See docs/profile-spec.md, section 4.4.
REPLACED_ONE_KEY_DOWN = ("tls", "ssh", "ipsec", "certificates", "key_sizes", "controls", "domain")

PROFILE = Struct(
    required={
        "profile": Struct(
            required={
                "spec": STR,
                "name": STR,
                "title": STR,
                "rules_version": STR,
                "source_document": STR,
                "source_url": STR,
                "last_reviewed": STR,
                "levels": Seq(STR),
                "default_level": STR,
                "files": Struct({"scoring": STR}, {"selftest": STR, "coverage": STR}),
                # `provisional`: references the standard has published that the list in `file`
                # does not have yet, each with where it is printed. docs/profile-spec.md, 4.1.
                # `catalog` is how the list is named to a reader ("ASD's catalog").
                "references": Struct({"file": STR, "pattern": STR}, {
                    "catalog": STR,
                    "provisional": Map(Struct({"document": STR, "page": INT, "pdf_page": INT})),
                }),
            },
            optional={
                "source_published": STR,
                "aliases": Seq(STR),
                "tld_hints": Seq(STR),
                # Milestone name -> "YYYY-MM-DD". Left out when the standard sets no dates.
                "milestones": Map(STR),
            },
        ),
        # The names the tables sort algorithms into, best first.
        "classifications": Seq(Struct({"name": STR}, {"role": STR})),
        # The post-quantum states a key exchange can be in, best first.
        "pq_readiness": Seq(Struct({
            "name": STR, "post_quantum": BOOL, "from": Seq(STR),
            "label": STR, "short": STR, "tone": STR, "tile": STR, "note": STR,
        }, {
            # A finding every endpoint in this state lists, for a state that is acceptable
            # enough to keep its band and still has to be said: a post-quantum key exchange
            # the standard accepts for now, or accepts at another level.
            "finding": STR,
            # Where the finding is true of some algorithms in the state and not of others,
            # the ones it is true of, under the names each protocol uses. Without this list
            # the finding applies to every endpoint in the state.
            "finding_only_for": Seq(STR),
        })),
        **{name: _TABLES[name] for name in _REQUIRED_TABLES},
        # Check id -> "on" or "off".
        "checks": Map(STR),
        # Finding key -> the reference shown beside it.
        "controls": Map(STR),
        "remediation": Struct({"readiness": Map(_ADVICE), "findings": Map(_ADVICE)}),
        # Report wording that belongs to the standard.
        "text": Struct({
            "report_subtitle": STR,
            "method_source": STR,
            "method_wording": STR,
            "method_notes": Seq(Struct({"title": STR, "body": STR})),
            "footer_citation": STR,
            "short_findings": Map(STR),
            "domain_verdict_meaning": STR,
            "sarif_tag": STR,
            "cbom": Struct({
                "classification_property": STR,
                "properties": Seq(Struct({"name": STR, "value": STR})),
            }),
        }),
    },
    optional={
        **{name: table for name, table in _TABLES.items() if name not in _REQUIRED_TABLES},
        # Level name -> the tables that level puts in place of the base ones.
        # A level may also give its own reference for a finding, one finding at a time: the
        # control that sets a limit can differ by level even where the finding is the same.
        "levels": Map(Struct({}, {**_TABLES, "controls": Map(STR)})),
        # Table (CLASS_FINDING_TABLES) -> classification -> the findings an algorithm of that
        # class raises wherever the scan sees it. docs/profile-spec.md, section 4.2.
        "class_findings": Map(Map(Seq(STR))),
        # Class findings that are notes: named in the report and marked informational, with
        # no points and no effect on the band. docs/profile-spec.md, section 4.2.
        "class_finding_notes": Seq(STR),
        # Reference -> why a scan cannot see it. Reports list them beside the checks not
        # assessed, so an absent requirement is explained. docs/profile-spec.md, section 4.7.
        "not_observable": Map(STR),
    },
)

_MULTIPLIER = Struct({"low": NUM, "medium": NUM, "high": NUM})

SCORING = Struct({
    "confidentiality": Struct({
        "cap": INT,
        "key_exchange": Map(INT),
        "no_pq_group_offered": INT,
        "data_lifetime_years": Struct({"5_to_10": INT, "over_10": INT}),
        "protocol": Map(INT),
        "unapproved_algorithm_offered": INT,
        "unapproved_algorithm_cap": INT,
        "criticality_multiplier": _MULTIPLIER,
    }, {
        # Needed when the profile has an ipsec.encryption table.
        "ipsec_encryption": Map(INT),
        # Finding key -> a token weight, for a finding that is a note and not a breach. The
        # report marks it "informational". Only findings a readiness state raises go here.
        "informational": Map(INT),
        # Finding key -> points of its own for a finding a classification raises
        # (class_findings), added once per endpoint. Without an entry it adds nothing.
        "class_findings": Map(INT),
        # The most all such notes together may add.
        "informational_note_cap": INT,
    }),
    "authentication": Struct(
        required={
            "cap": INT,
            "signature_algorithm": Map(INT),
            "hashes": Map(INT),
            "validation_failure_penalty": INT,
            "validation_failure_cap": INT,
            "obsolete_tls_penalty": INT,
            "key_size": Struct({"below_minimum": INT, "below_preferred": INT}),
            "informational_note_cap": INT,
            "unapproved_algorithm_offered": INT,
            "unapproved_algorithm_cap": INT,
            "criticality_multiplier": _MULTIPLIER,
        },
        optional={
            # Finding key -> points a domain row's finding adds instead of
            # validation_failure_penalty. 0 keeps the finding and its advice, with no points.
            "domain_finding_points": Map(INT),
            # TLS 1.2 signature scheme -> points tls_signature_not_accepted adds for it instead of
            # validation_failure_penalty. 0 keeps the finding and its advice, with no points.
            "tls_signature_points": Map(INT),
            # Milestone name -> what a certificate that outlives it is charged.
            "certificate_outlives": Map(Struct({"points": INT, "label": STR})),
            "classification_curve_violation": INT,
            # As under confidentiality: points of its own for a finding a classification raises.
            "class_findings": Map(INT),
            # Needed when the check certificate.validity is on.
            "certificate_validity_too_long": INT,
            # Needed when the check certificate.hash_strength is on.
            "certificate_hash_below_key_strength": INT,
            # Needed when the check certificate.issuer_strength is on.
            "certificate_issuer_weaker_than_key": INT,
            # Needed when certificate.rfc5280 and certificate.revocation_address are on.
            "certificate_not_rfc5280": INT,
            "certificate_no_revocation_address": INT,
        },
    ),
    "readiness_band": Struct({
        "disqualifiers": Seq(STR),
        "disqualify_obsolete_protocol": BOOL,
        "levels": Map(
            Struct({"name": STR, "summary": STR, "verdict": STR, "verdict_meaning": STR, "legend": STR}, {
                "requires_readiness": Seq(STR),
                "requires_pq_capability": BOOL,
                "blocked_by_findings": Seq(STR),
            }),
            key=INT,
        ),
    }),
})

COMMON = Struct({
    "default_profile": STR,
    "tls_groups": Map(STR),
    "tls_group_protocols": Map(Seq(STR)),
    "tls12_signature_schemes": Map(STR),
    "tls12_signature_scheme_offer": Seq(STR),
    "group_aliases": Map(STR),
    "key_type_aliases": Map(STR),
    "default_client_groups": Seq(STR),
    "post_quantum_markers": Seq(STR),
    "post_quantum_signature_keys": Seq(STR),
    # Certificate algorithms the library may not name, "OID" -> name, and the hash it names.
    "certificate_algorithms": Map(Struct({"name": STR}, {"hash": STR})),
    "cipher_families": Map(Struct({}, {"tls": Seq(STR), "ipsec": Seq(STR)})),
    "ipsec_aead_markers": Seq(STR),
    "tls_suite_key_exchange": Seq(Struct({"pattern": STR, "kind": STR}, {"group": STR})),
    "tls12_dhe_suites": Seq(STR),
    "tls12_fallback_suites": Seq(Struct({"code": STR, "name": STR})),
    "finite_field_group_bits": Map(INT),
    "safe_primes": Map(STR),
    "tls_suite_names": Map(STR),
    "tls13_suites": Seq(STR),
    # How reports name a domain row, from the domain checks a profile runs.
    "sarif": Struct({
        "no_category": Seq(STR),
        "also_breach": Seq(STR),
        "levels": Struct({"breach": STR, "finding": STR, "note": STR, "not_observed": STR}),
    }),
    "selftest": Map(Struct({"expectations": Seq(STR), "findings": Seq(STR)})),
    "release": Struct({"live_selftest_min_reached": NUM}),
    # Records some resolvers hide, and the question that shows whether a resolver returns them.
    "resolver_checks": Map(Struct({"name": STR, "type": STR, "says": STR, "left_out": STR}, {"signed": BOOL})),
    # How a report states a zone's DNSSEC, by state.
    "dnssec_states": Struct({"signed": STR, "not_linked": STR, "unsigned": STR}),
    # What a DNS check reads when no resolver was named and none was found.
    "no_system_resolver": STR,
    # IANA names for HPKE identifiers, by table, "0xNNNN" -> name.
    "hpke_names": Struct({"kems": Map(STR), "kdfs": Map(STR), "aeads": Map(STR)}),
    # IANA names for the numbers in DNSSEC records, by table, number -> name.
    "dnssec_names": Struct({"algorithms": Map(STR), "ds_digests": Map(STR), "nsec3_hashes": Map(STR)}),
    "simple_view": Struct({
        "key_exchange_note": STR,
        "post_quantum_support_not_observed": STR,
        "post_quantum_support_not_observed_meaning": STR,
        "post_quantum_support_not_observed_step": STR,
    }),
    "domain_rows": Struct({
        "groups": Map(Seq(STR)),
        "names": Map(STR),
        "several_groups": Struct({"legend": STR, "checked": STR}),
        "one_group": Struct({"legend": STR}),
        "results": Struct({"ok": STR, "issue": STR, "issues": STR, "not_observed": STR, "note": STR, "notes": STR}),
    }),
    "risk_score_legend": STR,
    "partly_observed": Struct({
        "confidentiality": Seq(STR),
        "authentication": Seq(STR),
        "neither": Seq(STR),
        "words": Struct({"partly": STR, "over": STR}),
    }),
})


@dataclass(frozen=True)
class Check:
    """One switchable check: what it needs from the profile before it can be turned on."""

    # Paths in the profile that must exist, written with dots.
    needs: tuple[str, ...] = ()
    # Paths in the scoring file that must exist.
    weights: tuple[str, ...] = ()


# The findings whose advice may name the suites a server accepts, with {suites} in `action`.
SUITE_FINDINGS = ("unapproved_cipher_accepted", "accepted_cipher_not_aes_gcm")

# Every check a profile can switch. A profile that names anything else does not load: a check
# id nobody implements would be a rule that never runs. docs/profile-spec.md, section 4.5.
CHECKS: dict[str, Check] = {
    "tls.version": Check(("tls.approved_versions",), ("confidentiality.protocol.tls_version_not_approved",)),
    "tls.cipher_family": Check(("tls.required_cipher_family",), ("confidentiality.protocol.cipher_not_aes_gcm",)),
    "tls.symmetric": Check(("tls.symmetric",), ("confidentiality.protocol.no_encryption",)),
    "tls.forward_secrecy": Check((), ("confidentiality.protocol.no_forward_secrecy",)),
    "tls.cipher_suites": Check(("tls.cipher_suites",), ("confidentiality.protocol.cipher_suite_not_accepted",)),
    "tls.signature_scheme": Check(
        ("tls.signature_schemes",), ("authentication.validation_failure_penalty",)
    ),
    # A CBC suite below TLS 1.3 is accepted only with encrypt-then-MAC (RFC 7366): the one a
    # server picks, and with --deep each one it accepts that the profile lists.
    "tls.encrypt_then_mac": Check((), (
        "confidentiality.protocol.cbc_without_encrypt_then_mac",
        "confidentiality.protocol.accepted_cbc_without_encrypt_then_mac",
    )),
    "tls.accepted_suites": Check(
        ("tls.symmetric",),
        ("confidentiality.protocol.unapproved_cipher_accepted", "confidentiality.protocol.no_forward_secrecy"),
    ),
    # The older TLS versions a server still accepts. A finding with the points of
    # confidentiality.protocol.unapproved_tls_version_accepted, or a note without them.
    "tls.accepted_versions": Check(("tls.approved_versions",)),
    # Whether the prime a TLS 1.2 DHE server makes itself is a safe prime, and its generator one
    # of large order.
    "tls.dh_safe_prime": Check((), (
        "confidentiality.protocol.dh_prime_not_safe", "confidentiality.protocol.dh_generator_not_accepted",
    )),
    # The groups a server accepts beside the one it picks: on TLS 1.3, and with --deep the curves
    # it takes on TLS 1.2. The points are optional:
    # confidentiality.protocol.unapproved_group_accepted.
    "tls.accepted_groups": Check(("key_exchange_groups",)),
    "tls.capability": Check(),
    "certificate.key_size": Check(("key_sizes",)),
    # The type of the leaf key, by public_key_algorithms at the target's level, and the key
    # types a role may not have (certificates.<role>.not_accepted_key_types).
    "certificate.key_type": Check(("public_key_algorithms",)),
    # How long a certificate may be valid, by role: certificates.<role>.max_days. The limits
    # may exist at some levels only, so there is nothing it needs at the base.
    "certificate.validity": Check((), ("authentication.certificate_validity_too_long",)),
    # Whether the hash of each certificate's signature is as strong as the key that signed it.
    "certificate.hash_strength": Check(
        ("certificate_hash_strength",), ("authentication.certificate_hash_below_key_strength",)
    ),
    # Whether the key that signed each certificate is at least as strong as the key in it.
    "certificate.issuer_strength": Check(
        ("certificate_key_strength",), ("authentication.certificate_issuer_weaker_than_key",)
    ),
    # The rules of RFC 5280 a certificate shows from its own bytes (rfc5280.py).
    "certificate.rfc5280": Check((), ("authentication.certificate_not_rfc5280",)),
    # Whether each certificate names a CRL or an OCSP responder. Neither is contacted.
    "certificate.revocation_address": Check((), ("authentication.certificate_no_revocation_address",)),
    # Whether the server staples an OCSP response, with --deep. An observation, never a finding.
    "certificate.ocsp_stapling": Check(),
    # Its limits may exist at some levels only, so there is nothing it needs at the base.
    "certificate.curves": Check((), ("authentication.classification_curve_violation",)),
    "certificate.milestones": Check(("profile.milestones",), ("authentication.certificate_outlives",)),
    "ssh.version": Check(("ssh.approved_protocol_versions",)),
    "ipsec.version": Check(("ipsec.approved_versions",)),
    "ipsec.encryption_family": Check(
        ("ipsec.required_encryption_family",), ("confidentiality.protocol.cipher_not_aes_gcm",)
    ),
    "ipsec.integrity": Check(),
    # The hashes a gateway says it allows in signatures (RFC 7427). No points: IKE rows have no
    # authentication score, and allowed is not used.
    # ML-KEM beside a classical group. The offer is sent only where this is on.
    "ipsec.additional_key_exchange": Check(("ipsec.hybrids",)),
    "ipsec.signature_hashes": Check(("ipsec.signature_hashes",)),
    "domain.spf": Check(),
    "domain.dmarc": Check(),
    "domain.dkim": Check(),
    "domain.mta_sts": Check(),
    "domain.hsts": Check(),
    # Whether the zone is signed, and with what (domain.dnssec in the profile).
    "domain.dnssec": Check(("domain.dnssec",)),
    # The HPKE algorithms in the domain's ECH configs (domain.ech in the profile).
    "domain.ech": Check(("domain.ech",)),
}
# "on": the check runs. "off": the standard has the rule and this profile does not assess it,
# so reports list it as not assessed. NOT_IN_STANDARD: the standard has no such rule, so there
# is nothing to assess and nothing to report; the coverage page says so once.
NOT_IN_STANDARD = "not_in_standard"

# The roles a certificate can have in a chain. The leaf is the first one sent. A root is a
# later certificate that signs itself. Anything between is an intermediate.
CERTIFICATE_ROLES = ("leaf", "intermediate", "root")

# The tables a profile may attach findings to by classification, and what the scan sees of
# each: the one algorithm in use, or every algorithm on offer.
CLASS_FINDING_TABLES = (
    "key_exchange_groups", "tls.accepted_groups", "tls.signature_schemes", "signature_patterns", "public_key_algorithms",
    "ssh.key_exchange", "ssh.host_keys", "ssh.ciphers", "ssh.macs",
    "ipsec.dh_groups", "ipsec.encryption", "ipsec.prf", "ipsec.integrity",
)
SWITCH = ("on", "off", NOT_IN_STANDARD)

# Readiness values the engine sets itself, so no profile may use them as state names.
# "unknown": the endpoint could not be measured. "not_applicable": there is no key exchange
# to judge, as on a domain row.
RESERVED_READINESS = ("unknown", "not_applicable")
TONES = ("good", "warning", "critical")
ROLES = ("unknown", "not_accepted")
# A cipher table may add this list beside its classifications: tokens that mean no
# encryption at all, which is scored on top of being not accepted.
NO_ENCRYPTION = "NO_ENCRYPTION"

# What a live self-test case can expect of an endpoint.
SELFTEST_EXPECT: dict[str, Any] = {
    "service": STR,
    "readiness": STR,
    "measured": BOOL,
    "findings": Seq(STR),
    "absent": Seq(STR),
    "group_contains": STR,
    "max_band": INT,
    "min_band": INT,
    "min_confidentiality": INT,
    # Observations the row must have a value for, whatever the value: that a record was read,
    # without pinning what it says (an ECH KEM or a DNSSEC algorithm the site may change).
    "observed": Seq(STR),
}

SELFTEST = Struct({
    "version": INT,
    "cases": Seq(Struct(
        required={"name": STR, "host": STR, "port": INT},
        optional={
            "protocol": STR,
            "level": STR,
            "criticality": STR,
            "data_lifetime_years": INT,
            # Records the case needs the resolver to return (common.yaml, resolver_checks).
            # When it does not, the case is left out of the run and says why.
            "needs": Seq(STR),
            # A server the self-test starts itself (local_servers.KINDS). The host is then
            # localhost and the port 0: the system picks one.
            "local": STR,
            "expect": Struct({}, SELFTEST_EXPECT),
        },
    )),
})

# The contract versions this engine reads. See docs/profile-spec.md.
SPEC_VERSIONS = ("1",)
