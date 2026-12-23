from __future__ import annotations

import copy
import datetime
import logging
import re

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from pqc_scan import profile, rfc5280, schema
from pqc_scan.models import CertificateData, HostFinding, Target

# A named logger, so a library consumer can silence or route these without touching the
# root logger, which is shared with whatever embeds this package.
_log = logging.getLogger(__name__)


def cipher_match_name(cipher_suite: str | None) -> str:
    """A cipher suite name in the form the symmetric rule tokens are written for.

    The tokens say `aes128`, which is how OpenSSL names TLS 1.2 suites
    (ECDHE-RSA-AES128-GCM-SHA256). TLS 1.3 and the IANA names write `AES_128`
    (TLS_AES_128_GCM_SHA256), so AES-128 on TLS 1.3 was never flagged. Only the separator
    inside the AES key size is removed: dropping every separator would let tokens like `des`
    match across word boundaries.
    """
    return re.sub(r"aes[_-](128|192|256)", r"aes\1", (cipher_suite or "").lower())


def uses_dhe(suite: str) -> bool:
    """Is this a finite-field DHE suite, by its name?"""
    named = profile.suite_key_exchange(suite, "TLSv1.2")
    return named is not None and named[0] == "dhe"


class RuleEngine:
    def __init__(self, profile_name: str | None = None):
        """Load one profile. With no name, the default named in common.yaml."""
        profile_name = profile_name or profile.default_profile()
        # Both files are checked against the contract before anything reads them: a wrong
        # type, an unknown key or a missing block stops here, with the line it is on.
        # Weights and band rules belong to the profile too: a second standard weighs things
        # differently, so each profile names its own scoring file.
        data, self.scoring = profile.load_profile(profile_name)

        self.profile_name = data["profile"]["name"]
        self.rules = data
        # The profile's own vocabulary. Everything below works from a name's place in these
        # lists and its role, so the spelling can be whatever the standard calls it.
        declared = data["classifications"]
        self.classes: list[str] = [item["name"] for item in declared]
        self.best_class: str = self.classes[0]
        self.worst_class: str = self.classes[-1]
        self.unknown_class: str = next(item["name"] for item in declared if item.get("role") == "unknown")
        self._not_accepted = frozenset(item["name"] for item in declared if item.get("role") == "not_accepted")
        self._severity = {name: index for index, name in enumerate(self.classes)}
        # Which of two algorithms we would rather a server chose. The same as severity, except
        # that an algorithm the standard does not know ranks below every one it places and
        # above one it rejects.
        placed = [name for name in self.classes if name != self.unknown_class and name not in self._not_accepted]
        rejected = [name for name in self.classes if name in self._not_accepted]
        self._preference = {name: index for index, name in enumerate([*placed, self.unknown_class, *rejected])}
        self.readiness_states: list[dict] = data["pq_readiness"]
        self.classical_state: str = next(
            item["name"] for item in self.readiness_states if not item["post_quantum"]
        )
        self._state_of_class = {
            source: item["name"] for item in self.readiness_states for source in item["from"]
        }
        # Tables a level has put in place of the base ones. Empty for the base rules.
        self.replaced: frozenset[str] = frozenset()
        self._level_views: dict[str, RuleEngine] = {}
        # Set on a level's view, so asking a view for another level starts from the base.
        self._base: RuleEngine | None = None
        block = data["profile"]
        if block["default_level"] not in block["levels"]:
            raise profile.ProfileError(
                f"profile '{self.profile_name}': default_level {block['default_level']!r} is not in "
                f"levels {block['levels']}"
            )
        unknown_levels = sorted(set(data.get("levels") or {}) - set(block["levels"]))
        if unknown_levels:
            raise profile.ProfileError(
                f"profile '{self.profile_name}': levels block names {unknown_levels}, "
                f"which profile.levels does not list"
            )
        # " (" followed by one of this standard's references: where a label's citation starts.
        self._reference_cut = re.compile(r" \((?=" + profile.reference_list(data["profile"])[0].pattern + ")")
        # The standard's dates, latest first. Empty when it sets none: then nothing is ever
        # charged for a certificate's expiry date. There is no default date. A standard with
        # no deadline used to be judged against 2028 and 2030 anyway.
        self.milestones: list[tuple[str, datetime.datetime]] = sorted(
            (
                (name, datetime.datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=datetime.UTC))
                for name, value in (data["profile"].get("milestones") or {}).items()
            ),
            key=lambda item: item[1], reverse=True,
        )

    def classify_key_exchange(self, group_name: str) -> str:
        if not group_name:
            return self.unknown_class
        g_clean = group_name.strip().lower()
        # Spellings are a wire fact shared by every profile; the position is this profile's.
        aliases = profile.common().get("group_aliases", {})
        key_groups = self.rules.get("key_exchange_groups", {})

        canonical = aliases.get(g_clean)
        targets_to_check = [canonical] if canonical else []
        targets_to_check.append(g_clean)

        for target in targets_to_check:
            if not target:
                continue
            t_lower = target.strip().lower()
            for classification_str, group_list in key_groups.items():
                for g in group_list:
                    if g.strip().lower() == t_lower:
                        # A named finite-field group has a size, and a level may set a
                        # higher DH minimum than the base. The table says where the group
                        # stands; the minimum can still rule it out.
                        size = profile.finite_field_group_bits().get(t_lower)
                        if size is not None and self._below_dh_minimum(size):
                            return self._rejected_class()
                        return classification_str

        measured = profile.MEASURED_DHE.fullmatch(g_clean)
        if measured:
            return self._classify_measured_dhe(int(measured.group(1)), key_groups)

        _log.warning("Unrecognised key exchange group: %r. Classified as %s.", group_name, self.unknown_class)
        return self.unknown_class

    def _classify_measured_dhe(self, bits: int, key_groups: dict[str, list[str]]) -> str:
        """A finite-field DH group a server made itself, known only by its modulus size.

        Two answers, both from the profile. Below `key_sizes.DH.minimum_bits` it is rejected.
        Otherwise it gets the classification of the largest named finite-field group that is
        no bigger than it: a 2048-bit prime is judged as ffdhe2048, a 3000-bit one too. If the
        profile names no group that small, nothing in it speaks for this modulus, and the
        answer is the unknown classification, never a pass.
        """
        if self._below_dh_minimum(bits):
            return self._rejected_class()
        sizes = profile.finite_field_group_bits()
        listed = {
            str(name).strip().lower(): str(classification)
            for classification, names in key_groups.items() for name in names
        }
        no_bigger = [(size, listed[name]) for name, size in sizes.items() if name in listed and size <= bits]
        if no_bigger:
            return max(no_bigger)[1]
        return self.unknown_class

    def _below_dh_minimum(self, bits: int) -> bool:
        """Is a DH modulus of this size under the profile's minimum at this level? A profile
        that sets no minimum rules nothing out here."""
        minimum = ((self.rules.get("key_sizes") or {}).get("DH") or {}).get("minimum_bits")
        return minimum is not None and bits < minimum

    def _rejected_class(self) -> str:
        """The classification for something the profile rules out: the most severe one it
        declares as not accepted."""
        return max(self._not_accepted, key=self.severity, default=self.worst_class)

    def resolve_level(self, level: str | None) -> str:
        """The level a target is judged at: its own, or the profile's default when it names
        none. A level the profile does not have is an error, never a silent default: judging
        a TOP SECRET system by the rules for an unclassified one would look like a pass."""
        block = self.rules["profile"]
        if level is None or str(level).strip() == "":
            return block["default_level"]
        if level not in block["levels"]:
            raise profile.ProfileError(
                f"level {level!r} is not one of the levels of profile '{self.profile_name}': "
                f"{', '.join(block['levels'])}"
            )
        return level

    def at(self, level: str | None) -> RuleEngine:
        """The rules as they apply at one level.

        A level replaces whole tables (docs/profile-spec.md, section 4.4). The result is an
        engine like this one whose `rules` are the base rules with that level's tables put in
        place. A level that changes nothing returns the base engine itself.
        """
        if self._base is not None:
            return self._base.at(level)
        name = self.resolve_level(level)
        overlay = (self.rules.get("levels") or {}).get(name)
        if not overlay:
            return self
        view = self._level_views.get(name)
        if view is None:
            merged = dict(self.rules)
            for block, value in overlay.items():
                if block in schema.REPLACED_ONE_KEY_DOWN:
                    merged[block] = {**(self.rules.get(block) or {}), **value}
                else:
                    merged[block] = value
            view = copy.copy(self)
            view.rules = merged
            view.replaced = frozenset(overlay)
            view._base = self
            self._level_views[name] = view
        return view

    def for_target(self, target: Target) -> RuleEngine:
        """The rules for one target, and the target marked with the level they were read at.

        A target that named no level leaves here carrying the profile's default, so every
        report says which level its result is for.
        """
        target.classification = self.resolve_level(target.classification)
        return self.at(target.classification)

    def outlived_milestone(self, not_after: datetime.datetime | None) -> str | None:
        """The latest milestone a certificate is still valid after, or None.

        Only the latest counts: a certificate valid past the final date is also valid past
        every earlier one, and charging each would count one fact several times.
        """
        if not_after is None:
            return None
        return next((name for name, date in self.milestones if not_after > date), None)

    def severity(self, classification: str | None) -> int:
        """How bad a classification is: 0 for the best, rising. A name the profile never
        declared counts as its "unknown" classification."""
        return self._severity.get(classification or "", self._severity[self.unknown_class])

    def preference(self, classification: str | None) -> int:
        """Rank for choosing the best of several algorithms; lower is better."""
        return self._preference.get(classification or "", len(self._preference))

    def is_not_accepted(self, classification: str | None) -> bool:
        """Is this classification a breach today, as the profile declares it?"""
        return classification in self._not_accepted

    def readiness_of(self, classification: str | None) -> str:
        """The readiness state of a key exchange with this classification. With no key
        exchange to judge, the state is the profile's classical one."""
        if classification is None:
            return self.classical_state
        return self._state_of_class.get(classification, "unknown")

    def readiness_finding(self, state: str | None, algorithms: list[str] | None = None) -> str | None:
        """The finding the profile attaches to a readiness state, or None.

        `algorithms` are the key exchange names that put the endpoint in the state: the
        negotiated group, or for SSH every method of the best class on offer. Where the
        profile limits the finding to some names (`finding_only_for`), it applies only when
        all of them are on that list. One that is not on it means the endpoint can already
        do what the finding asks for.
        """
        for item in self.readiness_states:
            if item["name"] != state or not item.get("finding"):
                continue
            only_for = item.get("finding_only_for")
            if only_for is None:
                return str(item["finding"])
            listed = {str(name).strip().lower() for name in only_for}
            names = [str(name).strip().lower() for name in algorithms or [] if name]
            return str(item["finding"]) if names and all(name in listed for name in names) else None
        return None

    def is_post_quantum_state(self, state: str | None) -> bool:
        return any(item["name"] == state and item["post_quantum"] for item in self.readiness_states)

    def certificate_signature_class(self, certificate: CertificateData) -> str:
        """A certificate's signature classification at this level.

        The inventory classifies each certificate once, by the base tables, because one
        certificate can serve endpoints at different levels. Where this level has its own
        signature table, the stored answer is the wrong level's, so it is worked out again.
        """
        if "signature_patterns" in self.replaced:
            return self.classify_signature(certificate.sig_algo)
        return certificate.sig_classification or self.unknown_class

    def check_on(self, check: str) -> bool:
        """Does this profile run the check? A check the profile leaves out is off.

        Asking about a check the engine does not have is a mistake in the code, so it raises
        instead of answering "off": a misspelt id here would switch a rule off for everyone.
        """
        if check not in schema.CHECKS:
            raise KeyError(f"no such check: {check}")
        return self.rules["checks"].get(check) == "on"

    def checks_not_in_standard(self) -> list[str]:
        """The checks this profile marks as no part of its standard, in the engine's order.
        They do not run and no report lists them: there is no requirement to have missed.
        The profile's coverage page names each one."""
        return [check for check in schema.CHECKS if self.rules["checks"].get(check) == schema.NOT_IN_STANDARD]

    def not_observable(self) -> list[tuple[str, str]]:
        """The requirements of the standard a scan cannot see, each with the reason, in the
        profile's order. Reports list them, so a requirement that is absent is explained and
        never silently missing. The top-level block only: `ipsec.not_observable` is the IPsec
        probe's own and stays with its rows."""
        return [(str(ref), str(why)) for ref, why in (self.rules.get("not_observable") or {}).items()]

    def checks_off(self) -> list[str]:
        """The checks the standard has a rule for that this profile does not run, in the
        engine's order. Reports list them, so a requirement nobody looked at is never mistaken
        for one met. A check the profile leaves out counts: only the profile saying
        "not_in_standard" takes a check off this list."""
        return [
            check for check in schema.CHECKS
            if self.rules["checks"].get(check) not in ("on", schema.NOT_IN_STANDARD)
        ]

    def in_required_family(self, protocol: str, cipher: str | None) -> bool:
        """Is this cipher in the family the profile requires for the protocol?"""
        key = "required_cipher_family" if protocol == "tls" else "required_encryption_family"
        return self.in_family(protocol, (self.rules.get(protocol) or {}).get(key) or "", cipher)

    @staticmethod
    def in_family(protocol: str, family: str, cipher: str | None) -> bool:
        """Is this cipher in the named family, as common.yaml defines it for the protocol?"""
        tokens = profile.cipher_family_tokens(family, protocol)
        return all(token in (cipher or "") for token in tokens)

    def reference(self, key: str) -> str | None:
        """The standard's reference behind a finding, as the profile writes it, or None."""
        return self.rules.get("controls", {}).get(key)

    def cite(self, key: str, note: str | None = None) -> str:
        """A finding as it is shown: the key, then its reference in brackets when the profile
        has one. `tls_version_not_approved (ISM-1139)` under the ISM, the bare key under a
        profile that cites nothing for it.

        The code only ever names the key. Which control stands behind it is the profile's
        business, so a second standard needs no code change to cite its own.
        """
        inside = ", ".join(part for part in (self.reference(key), note) if part)
        return f"{key} ({inside})" if inside else key

    def cited(self, key: str) -> str:
        """Just the bracketed reference, with its leading space, for a line that describes
        a measurement in words. Empty when the profile has no reference for it."""
        reference = self.reference(key)
        return f" ({reference})" if reference else ""

    def without_reference(self, label: str) -> str:
        """A finding label cut at its reference: `dmarc_policy_not_reject (ISM-1540): p=none`
        becomes `dmarc_policy_not_reject`. For the terminal table, where the reference crowds
        out the finding. A label that carries no reference is returned whole."""
        return self._reference_cut.split(label, maxsplit=1)[0]

    @staticmethod
    def certificate_role(index: int, certificate: CertificateData) -> str:
        """The role of a certificate in the chain a server sent: the first is the leaf, a
        later one that signs itself is a root, and anything else is an intermediate."""
        if index == 0:
            return "leaf"
        return "root" if certificate.is_self_signed else "intermediate"

    def judged_roles(self) -> list[str]:
        """The certificate roles this profile judges at this level: the leaf always, and any
        other role it names under `certificates`."""
        named = self.rules.get("certificates") or {}
        return [role for role in schema.CERTIFICATE_ROLES if role == "leaf" or role in named]

    def key_family_members(self, algorithm: str | None) -> list[str]:
        """The key types this profile lists that are parameter sets of `algorithm`: ML-DSA-44,
        ML-DSA-65 and ML-DSA-87 of ML-DSA. Empty for a name that is no such family."""
        wanted = str(profile.canonical_key_type(algorithm) or "").strip().lower()
        if not wanted:
            return []
        return [
            str(name) for name in self.rules.get("public_key_algorithms", {})
            if str(name).lower().startswith(wanted + "-")
        ]

    def minimum_key_bits(self, algorithm: str | None, role: str) -> int:
        """The smallest key of this type a certificate in this role may have: the role's own
        minimum where the profile gives one, the general one otherwise, 0 where neither."""
        limits = (self.rules.get("key_sizes") or {}).get(profile.canonical_key_type(algorithm)) or {}
        own = ((limits.get("by_role") or {}).get(role) or {}).get("minimum_bits")
        return int(own if own is not None else limits.get("minimum_bits", 0))

    def class_findings(self, table: str, classification: str | None) -> list[str]:
        """The findings this profile attaches to a classification in one table."""
        return [str(key) for key in ((self.rules.get("class_findings") or {}).get(table) or {}).get(classification or "") or []]

    def is_class_note(self, key: str) -> bool:
        """Whether the profile lists this class finding as a note: something the standard
        accepts today and that is still worth saying. It is named in the report and marked
        informational. It has no points and moves no band, and the profile check holds it
        to that."""
        return key in (self.rules.get("class_finding_notes") or [])

    def ssh_not_measured(self, method: str | None) -> str | None:
        """Why the scan cannot tell how strong this SSH key exchange method is, or None when
        it can. From ssh.not_measured, at this level."""
        table = (self.rules.get("ssh") or {}).get("not_measured") or {}
        wanted = str(method or "").lower()
        return next((str(why) for name, why in table.items() if str(name).lower() == wanted), None)

    def suite_accepted(self, suite: str, tls_version: str) -> bool:
        """Is this cipher suite on the profile's list for this TLS version, at this level?

        The list holds IANA names. A suite reported under OpenSSL's name is brought to its
        IANA name first; one with no known IANA name is on no list.
        """
        listed = ((self.rules.get("tls") or {}).get("cipher_suites") or {}).get(tls_version) or []
        name = profile.suite_iana_name(suite)
        return name is not None and name in listed

    def asks_encrypt_then_mac(self, suite: str | None, tls_version: str | None) -> bool:
        """Is encrypt-then-MAC a question for this suite: a CBC suite below TLS 1.3, under a
        profile with the rule, that the profile's list for this version holds? A suite the list
        leaves out is a finding already, whatever its MAC, so it is not asked about and cannot
        be charged twice. A profile with no list asks about every CBC suite."""
        if (
            not self.check_on("tls.encrypt_then_mac") or not tls_version or tls_version == "TLSv1.3"
            or not profile.suite_uses_cbc(suite)
        ):
            return False
        return not self.check_on("tls.cipher_suites") or self.suite_accepted(str(suite), tls_version)

    def accepted_dhe_below_minimum(self, finding: HostFinding) -> bool:
        """Is the DH modulus of the DHE suites this server accepts (--deep reads it once) below
        the smallest DH key the profile allows at this level?"""
        measured = profile.MEASURED_DHE.fullmatch(str(finding.observations.get("accepted_dhe_group") or ""))
        return measured is not None and int(measured[1]) < self.minimum_key_bits("DH", "leaf")

    def barred_accepted_suites(self, finding: HostFinding) -> dict[str, list[str]]:
        """The cipher suites a server still accepts and this profile does not, by the finding
        each one raises. The scorer counts them and the advice names them, from this one list.

        `unapproved_cipher_accepted`: a cipher the profile rejects, or with an exact list of
        suites, one that is not on it. `accepted_cipher_not_aes_gcm`: an accepted cipher outside
        the family the profile requires, where the server does not pick it. One it picks is
        `cipher_not_aes_gcm` already, and a suite the first finding names is not counted twice.
        """
        if not self.check_on("tls.accepted_suites"):
            return {}
        symmetric = (self.rules.get("tls") or {}).get("symmetric") or {}
        rejected = [name for name in self.classes if self.is_not_accepted(name)]
        weak_tokens = [
            token for classification in [*rejected, schema.NO_ENCRYPTION]
            for token in symmetric.get(classification, []) if token
        ]
        # With an exact list, a suite the server accepts that is not on it counts too. The
        # enumeration offers TLS 1.2 at most, so behind TLS 1.3 the list to judge by is the one
        # for TLS 1.2, and otherwise the version the server negotiated.
        listed_for = finding.tls_version or finding.max_supported_tls or ""
        if listed_for == "TLSv1.3":
            listed_for = "TLSv1.2"

        def shown(suite: str | None) -> str:
            return profile.suite_iana_name(suite) or suite or ""

        # The DHE suites a server accepts use its one modulus, read once with --deep. Below the
        # level's minimum (ISM-0472 and ISM-1759 under the ISM), each of them is a suite the
        # profile does not allow.
        small_dhe = self.accepted_dhe_below_minimum(finding)

        picked = shown(finding.cipher_suite)
        barred: dict[str, set[str]] = {}
        for suite in finding.accepted_cipher_suites:
            cipher = cipher_match_name(suite)
            if any(token in cipher for token in weak_tokens) or (small_dhe and uses_dhe(suite)) or (
                self.check_on("tls.cipher_suites") and not self.suite_accepted(suite, listed_for)
            ):
                barred.setdefault("unapproved_cipher_accepted", set()).add(shown(suite))
            elif (
                self.check_on("tls.cipher_family") and shown(suite) != picked
                and not self.in_required_family("tls", cipher)
            ):
                barred.setdefault("accepted_cipher_not_aes_gcm", set()).add(shown(suite))
        return {key: sorted(names) for key, names in barred.items()}

    def probe_groups(self) -> list[str]:
        """The TLS groups the capability probe tries under this profile.

        Every group the profile has a position on that also has a codepoint, in common.yaml
        order. A group the profile does not classify is never offered, so a codepoint added
        for another standard cannot change what a scan under this one sends or reports.
        """
        classified = {
            str(name).strip().lower()
            for names in self.rules.get("key_exchange_groups", {}).values()
            for name in names or []
        }
        return [name for name in profile.tls_group_codepoints() if name.lower() in classified]

    def classify_signature(self, sig_name: str) -> str:
        if not sig_name:
            return self.unknown_class
        s_clean = sig_name.strip().lower()
        patterns = self.rules.get("signature_patterns", [])
        for entry in patterns:
            pat = entry.get("pattern", "")
            if pat and re.search(str(pat).strip().lower(), s_clean, re.IGNORECASE):
                cls = entry.get("classification")
                if cls:
                    return str(cls)
        key_exchange_class = self.classify_key_exchange(sig_name)
        if key_exchange_class != self.unknown_class:
            return key_exchange_class
        _log.warning("Unrecognised signature algorithm: %r. Classified as %s.", sig_name, self.unknown_class)
        return self.unknown_class

    def classify_tls_signature_scheme(self, name: str) -> str:
        """Classify a TLS 1.2 handshake signature scheme from profile data.

        An ECDSA scheme takes the worse of its hash's class and its own class in the table, where
        it has one. Its curve component does not identify the certificate key's curve, which is
        checked separately.
        """
        if not name:
            return self.unknown_class
        wanted = name.strip().lower()
        listed = next((
            str(classification)
            for classification, names in (self.rules.get("tls") or {}).get("signature_schemes", {}).items()
            if wanted in {str(item).strip().lower() for item in names}
        ), None)
        if wanted.startswith("ecdsa_"):
            digest = re.search(r"_(sha(?:3[_-]?)?\d+(?:[_-]\d+)?|shake\d+)$", wanted)
            if digest:
                hash_name = digest.group(1).replace("_", "-")
                for classification, names in (self.rules.get("hashes") or {}).items():
                    if hash_name in {str(item).strip().lower() for item in names}:
                        return max(str(classification), listed or str(classification), key=self.severity)
                return self.unknown_class
        return listed or self.unknown_class

    def ssh_ignored(self, name: str) -> bool:
        """Signalling entries that appear in a KEXINIT name-list but are not algorithms."""
        return name.strip().lower() in {
            item.lower() for item in self.rules.get("ssh", {}).get("ignore", [])
        }

    def classify_ssh(self, category: str, name: str) -> str:
        """Classify one SSH algorithm.

        `category` is key_exchange, host_keys, ciphers or macs. OpenSSH certificate host key
        types are the base algorithm with a suffix, so they inherit the base classification
        rather than falling through to REVIEW. The base name of a security key type keeps its
        own `@openssh.com`: `sk-ssh-ed25519-cert-v01@openssh.com` is a certificate of
        `sk-ssh-ed25519@openssh.com`, so that name is tried when the bare one matches nothing.
        """
        if not name:
            return self.unknown_class
        cleaned = name.strip().lower()
        candidates = [cleaned]
        # OpenSSH 10.6 names the certificates of its hybrid keys with "-cert" alone.
        for suffix in ("-cert-v01@openssh.com", "-cert-v00@openssh.com", "-cert"):
            if cleaned.endswith(suffix):
                base = cleaned[: -len(suffix)]
                candidates = [base, base + "@openssh.com"]
                break
        table = self.rules.get("ssh", {}).get(category, {})
        for candidate in candidates:
            for classification, entries in table.items():
                for entry in entries or []:
                    if str(entry).strip().lower() == candidate:
                        return str(classification)
        _log.warning("Unrecognised SSH %s algorithm: %r", category, name)
        return self.unknown_class

    def classify_ipsec(self, category: str, name: str, key_bits: int | None = None) -> str:
        """Classify one IKEv2 transform. `category` is encryption, prf, integrity or dh_groups.

        An encryption transform comes with a key length, and a standard may accept one
        length and not another. So a table may list the transform with its length, as
        `ENCR_AES_GCM_16_256`. That name is looked up first, then the bare transform.
        """
        if not name:
            return self.unknown_class
        listed = self._ipsec_listed(category)
        found = self.ipsec_listed_as(category, name, key_bits)
        if found is not None:
            return listed[found]
        _log.warning("Unrecognised IPsec %s transform: %r", category, name)
        return self.unknown_class

    def classify_ike_hybrid(self, group: str | None, kem: str) -> str:
        """Classify a D-H group with one additional key exchange beside it (RFC 9370), by the
        first of the profile's rules that has both. A pair no rule has is unknown."""
        for rule in self.rules.get("ipsec", {}).get("hybrids") or []:
            groups = rule.get("groups")
            if kem in rule["kems"] and (groups is None or group in groups):
                return str(rule["classification"])
        return self.unknown_class

    def _ipsec_listed(self, category: str) -> dict[str, str]:
        """One IKEv2 table at this level, as transform name -> classification."""
        table = self.rules.get("ipsec", {}).get(category, {})
        return {
            str(entry).strip().upper(): str(classification)
            for classification, entries in table.items() for entry in entries or []
        }

    def ipsec_listed_as(self, category: str, name: str | None, key_bits: int | None = None) -> str | None:
        """The name this profile's table judges the transform under: with its key length
        where the table lists it that way (`ENCR_AES_GCM_16_128`), bare otherwise. None for
        a transform the table does not list.

        A finding that names a transform uses this name, so a key length the standard
        rejects is in the finding and not only in the class.
        """
        if not name:
            return None
        cleaned = name.strip().upper()
        listed = self._ipsec_listed(category)
        for candidate in ([f"{cleaned}_{key_bits}"] if key_bits else []) + [cleaned]:
            if candidate in listed:
                return candidate
        return None

    def classify_public_key(self, algorithm: str) -> str:
        if not algorithm:
            return self.unknown_class
        algorithms = {str(name).lower(): str(value) for name, value in self.rules.get("public_key_algorithms", {}).items()}
        # One name per kind of key: rsaEncryption and rsassaPss are RSA.
        wanted = str(profile.canonical_key_type(algorithm)).strip().lower()
        if wanted in algorithms:
            return algorithms[wanted]
        # A parameter set the profile does not list falls back to its family: ML-DSA-99 to
        # ML-DSA. The longest matching name wins.
        family = max((name for name in algorithms if wanted.startswith(name + "-")), key=len, default=None)
        if family:
            return algorithms[family]
        # A composite key (RFC 10073) has the name of the signatures it makes, and is judged by
        # the same patterns, so a profile states its position on each hybrid once.
        if profile.is_composite_signature(wanted):
            return self.classify_signature(wanted)
        _log.warning("Unrecognised public key algorithm: %r. Classified as %s.", algorithm, self.unknown_class)
        return self.unknown_class

# The cryptography library's ML-DSA key classes, by the name of the parameter set. Looked up
# by class name so an older library without ML-DSA support still imports this module.
_ML_DSA_KEYS = {
    "MLDSA44PublicKey": "ML-DSA-44",
    "MLDSA65PublicKey": "ML-DSA-65",
    "MLDSA87PublicKey": "ML-DSA-87",
}


def _public_key_details(public_key: object) -> tuple[str, int | None, str | None]:
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size, None
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        # The curve under the name profiles use for it, the same name it has as a key
        # exchange group: the library says secp521r1 where the rules say p-521.
        return "ECDSA", public_key.key_size, profile.canonical_group(public_key.curve.name)
    # Ed25519 and Ed448 keys carry no key_size attribute at all, so reading one raised
    # AttributeError on every Ed25519 certificate. Both curves are fixed size.
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, "ed25519"
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 448, "ed448"
    if isinstance(public_key, dh.DHPublicKey):
        return "DH", public_key.key_size, None
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size, None
    # ML-DSA keys are named by their parameter set, because that is what a standard rules on:
    # ML-DSA-44, ML-DSA-65 and ML-DSA-87 are three different answers. The class name
    # (MLDSA87PublicKey) used to be reported as the algorithm, which no profile lists, so a
    # real ML-DSA certificate came out unclassified.
    parameter_set = _ML_DSA_KEYS.get(type(public_key).__name__)
    if parameter_set:
        return parameter_set, None, None
    return type(public_key).__name__, getattr(public_key, "key_size", None), None


def _library_name(oid: x509.ObjectIdentifier) -> str | None:
    """The library's name for an OID, or None where it has none. It says "Unknown OID" then,
    which is not a name."""
    name = getattr(oid, "_name", None)
    return name if name and name != "Unknown OID" else None


def parse_certificate_pem(pem_data: str, engine: RuleEngine) -> CertificateData:
    certificate = x509.load_pem_x509_certificate(pem_data.encode("ascii"))
    public_key: object | None
    try:
        public_key = certificate.public_key()
        public_key_algo, public_key_size, public_key_curve = _public_key_details(public_key)
    except (UnsupportedAlgorithm, ValueError) as error:
        # Older versions of the library say "Unknown key type" with a ValueError. Any other
        # ValueError is a broken key of a type it does know, which stays a parse error.
        if isinstance(error, ValueError) and not str(error).startswith("Unknown key type"):
            raise
        # A key the library cannot read, such as SLH-DSA or a composite ML-DSA key. It is named
        # by its OID, from common.yaml where it is there, so the certificate is still judged:
        # a name no profile lists reads REVIEW. Until 0.10.0 the whole certificate was lost.
        public_key = None
        key_oid = certificate.public_key_algorithm_oid
        known = profile.certificate_algorithm(key_oid.dotted_string)
        public_key_algo = known[0] if known else (_library_name(key_oid) or key_oid.dotted_string)
        public_key_size, public_key_curve = None, None
    try:
        raw_cn = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        subject_cn = raw_cn.decode("utf-8", "replace") if isinstance(raw_cn, bytes) else raw_cn
    except IndexError:
        subject_cn = None
    try:
        sans = [str(value.value) if hasattr(value, "value") else str(value) for value in certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
    except x509.ExtensionNotFound:
        sans = []
    try:
        is_ca = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    try:
        not_before = certificate.not_valid_before_utc
        not_after = certificate.not_valid_after_utc
    except AttributeError:
        not_before = certificate.not_valid_before.replace(tzinfo=datetime.UTC)
        not_after = certificate.not_valid_after.replace(tzinfo=datetime.UTC)
    signature_oid = certificate.signature_algorithm_oid
    known_signature = profile.certificate_algorithm(signature_oid.dotted_string)
    try:
        algorithm = certificate.signature_hash_algorithm
        sig_hash = algorithm.name if algorithm is not None else None
    except (ValueError, AttributeError, UnsupportedAlgorithm):
        # Ed25519, Ed448, ML-DSA and SLH-DSA have no separate signature hash, and an algorithm
        # the library does not know raises UnsupportedAlgorithm. The table may name the hash.
        sig_hash = None
    if known_signature is not None:
        sig_algo = known_signature[0]
        sig_hash = sig_hash or known_signature[1]
    else:
        sig_algo = _library_name(signature_oid) or signature_oid.dotted_string

    signer_key_id, own_key_id = rfc5280.key_identifiers(certificate)
    return CertificateData(
        fingerprint_sha256=certificate.fingerprint(hashes.SHA256()).hex(),
        subject_cn=subject_cn,
        sans=sans,
        issuer=certificate.issuer.rfc4514_string(),
        subject=certificate.subject.rfc4514_string(),
        not_before=not_before,
        not_after=not_after,
        pub_key_algo=public_key_algo,
        pub_key_size=public_key_size,
        pub_key_curve=public_key_curve,
        pub_key_exponent=public_key.public_numbers().e if isinstance(public_key, rsa.RSAPublicKey) else None,
        sig_algo=sig_algo,
        sig_hash=sig_hash,
        is_self_signed=rfc5280.self_signed(certificate),
        is_ca=is_ca,
        rfc5280_problems=rfc5280.problems(certificate, not_before, not_after),
        revocation_address=rfc5280.has_revocation_address(certificate),
        no_revocation_available=rfc5280.says_no_revocation(certificate),
        signer_key_id=signer_key_id,
        own_key_id=own_key_id,
        der=certificate.public_bytes(serialization.Encoding.DER),
        pub_key_classification=engine.classify_public_key(public_key_algo),
        sig_classification=engine.classify_signature(sig_algo),
    )
