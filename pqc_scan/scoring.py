import re
from decimal import Decimal
from pathlib import Path
from typing import Any, ClassVar

import yaml

from pqc_scan import revocation, rfc5280, schema
from pqc_scan.collectors import CLOSED_DURING_HANDSHAKE, VALIDATION_FINDINGS
from pqc_scan.ike_probe import HYBRID_CHOSEN, HYBRID_UNCLEAR, IDENTITY_HASH, REFUSED
from pqc_scan.models import MOST_LISTED, CertificateData, HostFinding, listed, shown_name
from pqc_scan.parsers import RuleEngine, cipher_match_name, uses_dhe
from pqc_scan.profile import (
    MEASURED_DHE,
    canonical_group,
    canonical_key_type,
    is_post_quantum,
    no_system_resolver,
    sarif_also_breach,
    suite_iana_name,
)


def scaled(subtotal: int, multiplier: float) -> int:
    """A subtotal times a criticality multiplier, rounded down.

    Worked in decimal, as the rule file writes the multiplier. In floating point 90 x 0.7 is
    just under 63, and rounding that down gave 62.
    """
    return int(subtotal * Decimal(str(multiplier)))


_MOST_SIGNERS_TRIED = 4


class Scorer:
    def __init__(self, engine: RuleEngine | None = None, *, rules_path: str | None = None):
        """Weights come from the profile the engine loaded.

        Pass the same engine that classifies the findings, so the positions and the weights
        are always one standard's. `rules_path` reads one weights file directly, for tests.
        """
        # Kept for the questions a band asks about a classification by role, such as which
        # ones are a breach today. Those answers are the profile's, not this class's.
        self.engine = engine or RuleEngine()
        if rules_path:
            with Path(rules_path).open(encoding="utf-8") as f:
                self.weights = yaml.safe_load(f)
        else:
            self.weights = self.engine.scoring

    def _unapproved_offered(self, finding: HostFinding, roles: tuple[str, ...], weights: dict,
                            engine: RuleEngine) -> tuple[int, list[str]]:
        """Only accepted algorithms may be offered (ISM-0471 under the ISM).

        An endpoint that OFFERS an unapproved algorithm will use it when a client asks for it,
        so offering one is a breach in itself, not only a risk when it is selected. Charged per
        algorithm and capped so a long legacy list cannot swamp the rest of the score.
        """
        offenders = [
            item["name"]
            for role in roles
            for item in finding.algorithms.get(role, [])
            if engine.is_not_accepted(item["classification"])
        ]
        if not offenders:
            return 0, []
        per = weights.get("unapproved_algorithm_offered", 0)
        total = min(len(offenders) * per, weights.get("unapproved_algorithm_cap", len(offenders) * per))
        label = f"{engine.cite('unapproved_algorithm_offered')}: {', '.join(offenders)}"
        return total, [label]

    def _score_ssh(self, finding: HostFinding, engine: RuleEngine) -> None:
        """Score an SSH endpoint with the same weights the TLS path uses.

        The ISM's Secure Shell section directs the reader back to the approved-algorithm
        controls, so key exchange is the confidentiality dimension and the host key is the
        authentication dimension, exactly as for TLS.
        """
        conf_weights = self.weights["confidentiality"]
        auth_weights = self.weights["authentication"]
        criticality = finding.target.criticality
        conf_multiplier = conf_weights["criticality_multiplier"][criticality]
        auth_multiplier = auth_weights["criticality_multiplier"][criticality]

        kex = finding.algorithms.get("key_exchange", [])
        host_keys = finding.algorithms.get("signature", [])
        if not kex and not host_keys:
            finding.confidentiality_explanation = "Not measured (no algorithms observed)."
            finding.authentication_explanation = "Not measured (no algorithms observed)."
            finding.pq_readiness = "unknown"
            return

        def best(entries):
            return min((item["classification"] for item in entries), key=engine.severity, default=None)

        def worst(entries):
            return max((item["classification"] for item in entries), key=engine.severity, default=None)

        # Confidentiality: the strongest key exchange is what a modern client gets.
        best_kex = best(kex)
        readiness = engine.readiness_of(best_kex)
        conf_score = conf_weights["key_exchange"][best_kex or engine.worst_class]
        conf_explanation = [f"best key exchange offered -> {best_kex or 'none'} (+{conf_score})"]
        if not engine.is_post_quantum_state(readiness):
            conf_score += conf_weights["no_pq_group_offered"]
            conf_explanation.append(f"no post-quantum key exchange offered (+{conf_weights['no_pq_group_offered']})")
            finding.pq_status = "not_supported"
        else:
            finding.pq_status = "supported"
        lifetime = finding.target.data_lifetime_years
        if lifetime > 10:
            conf_score += conf_weights["data_lifetime_years"]["over_10"]
            conf_explanation.append(f"data_lifetime > 10y (+{conf_weights['data_lifetime_years']['over_10']})")
        elif lifetime >= 5:
            conf_score += conf_weights["data_lifetime_years"]["5_to_10"]
            conf_explanation.append(f"data_lifetime > 5y (+{conf_weights['data_lifetime_years']['5_to_10']})")
        penalty, labels = self._unapproved_offered(finding, ("key_exchange", "cipher", "mac"), conf_weights, engine)
        if penalty:
            conf_score += penalty
            conf_explanation.append(f"{labels[0]} (+{penalty})")
            finding.rule_findings.extend(labels)
        deciding = [item["name"] for item in kex if item["classification"] == best_kex]
        conf_score += self._readiness_finding(finding, engine, readiness, deciding, conf_weights, conf_explanation)
        conf_score += self._class_points(finding, {}, engine, conf_weights, conf_explanation)
        # A method whose strength is settled only when the exchange runs. The table judges
        # the method; what it would actually use was not measured, and the report says so.
        # One the profile already rejects needs no such note.
        for item in kex:
            why = engine.ssh_not_measured(item["name"])
            if why is None or engine.is_not_accepted(item["classification"]):
                continue
            label = f"{engine.cite('ssh_key_exchange_strength')} (not observed: {item['name']}, {why})"
            if label not in finding.rule_findings:
                finding.rule_findings.append(label)
        # Unknown is neither good nor bad. Where a measured method of the best class is on
        # offer, that is what a client gets, and the note above is all there is to say. Where
        # every method of the best class is one the scan cannot measure, the key exchange
        # itself is not measured.
        unmeasured_kex = [name for name in deciding if engine.ssh_not_measured(name) is not None]
        kex_not_measured = bool(deciding) and len(unmeasured_kex) == len(deciding)
        finding.confidentiality_score = min(conf_weights["cap"], scaled(conf_score, conf_multiplier))
        finding.confidentiality_explanation = "\n    ".join(conf_explanation) + (
            f"\n    subtotal {conf_score} x criticality {criticality} {conf_multiplier} = {finding.confidentiality_score}"
        )

        # Authentication: the weakest host key is what an attacker steers a client toward.
        worst_key = worst(host_keys)
        auth_score = auth_weights["signature_algorithm"][worst_key or engine.worst_class]
        auth_explanation = [f"weakest host key offered -> {worst_key or 'none'} (+{auth_score})"]
        penalty, labels = self._unapproved_offered(finding, ("signature",), auth_weights, engine)
        if penalty:
            auth_score += penalty
            auth_explanation.append(f"{labels[0]} (+{penalty})")
            finding.rule_findings.extend(labels)
        if "ssh_version_not_approved" in finding.validation_failures:
            points = auth_weights["validation_failure_penalty"]
            auth_score += points
            auth_explanation.append(f"{engine.cite('ssh_version_not_approved')} (+{points})")
        auth_score += self._class_points(finding, {}, engine, auth_weights, auth_explanation)
        finding.authentication_score = min(auth_weights["cap"], scaled(auth_score, auth_multiplier))
        finding.authentication_explanation = "\n    ".join(auth_explanation) + (
            f"\n    subtotal {auth_score} x criticality {criticality} {auth_multiplier} = {finding.authentication_score} (capped at {auth_weights['cap']})"
        )

        finding.pq_readiness = readiness
        if kex_not_measured:
            # No confidentiality score and no readiness, so no band: the same as any endpoint
            # whose key exchange could not be read. The host keys were read, and stay scored.
            reason = engine.ssh_not_measured(unmeasured_kex[0])
            finding.confidentiality_score = None
            finding.confidentiality_explanation = (
                f"Not measured (key exchange {', '.join(unmeasured_kex)}: {reason})."
            )
            finding.pq_readiness = "unknown"
            finding.pq_status = "not_determinable"

    def _score_ipsec(self, finding: HostFinding, engine: RuleEngine) -> None:
        """Score an IKEv2 responder.

        IKEv2 returns the single proposal the responder chose, not a menu, so there is no
        best/worst distinction to make: what came back IS what a peer gets. Confidentiality
        is the D-H group plus the encryption transform. There is no authentication score:
        who the gateway is, is settled in IKE_AUTH, which the scan does not see. The
        integrity transform is classed and named, and scored on neither side.
        """
        conf_weights = self.weights["confidentiality"]
        criticality = finding.target.criticality
        conf_multiplier = conf_weights["criticality_multiplier"][criticality]

        def one(role: str) -> str | None:
            entries = finding.algorithms.get(role, [])
            return entries[0]["classification"] if entries else None

        group = one("key_exchange")
        if group is None:
            why = self.IKE_REFUSED if REFUSED in (finding.observations.get("notify") or []) else "no IKE response"
            finding.confidentiality_explanation = f"Not measured ({why})."
            finding.authentication_explanation = f"Not measured ({why})."
            finding.pq_readiness = "unknown"
            return

        conf_score = conf_weights["key_exchange"][group]
        # A hybrid is named with both halves, ECP_384+ML_KEM_768, and judged as a pair.
        hybrid = finding.observations.get("hybrid_offer") == HYBRID_CHOSEN
        what, reference = ("hybrid", "ipsec_hybrid") if hybrid else ("D-H group", "ipsec_dh_group")
        conf_explanation = [
            f"IKE {what} {finding.negotiated_group} -> {group}{engine.cited(reference)} (+{conf_score})"
        ]
        if finding.observations.get("hybrid_offer") == HYBRID_UNCLEAR:
            note = f"{engine.cite('ipsec_hybrid')} (not observed: {self.IKE_HYBRID_UNCLEAR})"
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)
        self._name_rejected_transforms(finding, engine)
        self._name_rejected_signature_hashes(finding, engine)

        # What the chosen encryption transform costs is a weight per classification, so the
        # profile decides which classifications are charged and how much.
        cipher = one("cipher")
        points = conf_weights["ipsec_encryption"][cipher] if cipher else 0
        if points:
            conf_score += points
            conf_explanation.append(
                f"encryption {finding.cipher_suite} -> {cipher}{engine.cited('ipsec_encryption')} (+{points})"
            )
        if engine.cite("ipsec_encryption_not_aes_gcm") in finding.rule_findings:
            points = conf_weights["protocol"]["cipher_not_aes_gcm"]
            family = engine.rules["ipsec"]["required_encryption_family"]
            conf_score += points
            conf_explanation.append(
                f"encryption is not {family}{engine.cited('ipsec_encryption_not_aes_gcm')} (+{points})"
            )

        # Readiness is about post-quantum, and for IPsec the classification table cannot
        # always answer it: under the ISM, ECP_384 is TRANSITIONAL because ISM-0999 PREFERS
        # it, not because it is quantum-resistant, and reading readiness off that reported a
        # plain ECDH gateway as a hybrid. So a profile may name the state of each group in
        # ipsec.pq_readiness, and a group it does not name there is classical. A profile
        # without that map is judged by the classification, like every other protocol.
        by_group = (engine.rules.get("ipsec") or {}).get("pq_readiness")
        if by_group is None or hybrid:                      # the map names groups, not pairs
            finding.pq_readiness = engine.readiness_of(group)
        else:
            named = {str(key).upper(): value for key, value in by_group.items()}
            finding.pq_readiness = named.get((finding.negotiated_group or "").upper(), engine.classical_state)
            if engine.is_not_accepted(group):
                # The map goes by name and a level may reject the group. A group the profile
                # rejects for this target is not a step towards post-quantum.
                finding.pq_readiness = engine.classical_state
        finding.pq_status = "supported" if engine.is_post_quantum_state(finding.pq_readiness) else "not_supported"
        if finding.pq_status == "not_supported":
            conf_score += conf_weights["no_pq_group_offered"]
            conf_explanation.append(f"no post-quantum key exchange (+{conf_weights['no_pq_group_offered']})")
        conf_score += self._readiness_finding(
            finding, engine, finding.pq_readiness, [(finding.negotiated_group or "").rpartition("+")[2]],
            conf_weights, conf_explanation,
        )
        conf_score += self._class_points(finding, {}, engine, conf_weights, conf_explanation)

        finding.confidentiality_score = min(conf_weights["cap"], scaled(conf_score, conf_multiplier))
        finding.confidentiality_explanation = "\n    ".join(conf_explanation) + (
            f"\n    subtotal {conf_score} x criticality {criticality} {conf_multiplier} = {finding.confidentiality_score}"
        )
        if group == engine.unknown_class:
            # Unknown is neither good nor bad. A group this profile does not list has no
            # classification, so the strength of the key exchange is not known. It used to be
            # charged the weight of the unknown class and called classical, which put the
            # gateway in the sound band on no evidence. So: no confidentiality score and no
            # readiness, hence no band, the same as an SSH server whose key exchange could
            # not be measured. The other transforms were read and stay judged.
            why = self.IKE_GROUP_NOT_LISTED.format(group=finding.negotiated_group)
            note = f"{engine.cite(reference)} (not observed: {why})"
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)
            finding.confidentiality_score = None
            finding.confidentiality_explanation = f"Not measured ({why})."
            finding.pq_readiness = "unknown"
            finding.pq_status = "not_determinable"

        # Unknown must not read as good. Who the gateway is, and how it proves it (a
        # certificate, a shared key), is settled in IKE_AUTH, which needs credentials, so the
        # scan does not see it. An IKE row therefore has no authentication score. It used to
        # carry the weight of the integrity transform there, and on most gateways that was a
        # 0, which read as "authentication meets the profile". The integrity transform is in
        # neither score: integrity is not authentication and it is not confidentiality. One
        # the profile rejects is named by ipsec_transform_not_accepted and keeps the gateway
        # out of the sound band, and the explanation still says how the profile classes it.
        integrity = one("mac")
        note = f"{engine.cite('ike_peer_authentication')} ({self.IKE_PEER_AUTH_NOTE})"
        if note not in finding.rule_findings:
            finding.rule_findings.append(note)
        finding.authentication_score = None
        finding.authentication_explanation = "\n    ".join([
            self.IKE_AUTH_NOT_MEASURED,
            f"integrity transform {finding.observations.get('integrity')} -> "
            f"{integrity or 'none'}{engine.cited('ipsec_integrity')}, not scored",
        ])

    # A gateway that answered before, and gave the offer of a hybrid no answer that can be read.
    IKE_HYBRID_UNCLEAR = "the gateway gave no clear answer to the offer of a hybrid"

    # A gateway that answered, and took neither the first offer nor the wider one.
    IKE_REFUSED = "the gateway refused every transform the scan offered"

    # What a row and its explanation say of the part of IKE the scan cannot reach.
    IKE_PEER_AUTH_NOTE = "not observed: it needs credentials"
    IKE_AUTH_NOT_MEASURED = "Not measured (peer authentication is settled in IKE_AUTH, which needs credentials)."
    # A key exchange group, or a key type, that the profile has no position on.
    IKE_GROUP_NOT_LISTED = "this profile does not list IKE group {group}, so its strength is not known"
    KEY_PARAMETER_SET_NOT_READ = "its parameter set was not read"
    KEY_TYPE_NOT_LISTED = "this profile does not list that key type"
    # The finding keys of the two lines that say a certificate has no verdict: it was not
    # read, or it was read and the connection that validates it gave no answer.
    CERTIFICATE_NOT_JUDGED: ClassVar[tuple[str, ...]] = ("certificate", "certificate_validation")

    # What a TLS row says when the handshake answered and the probe that reads the key
    # exchange did not, by the collector's word for it.
    KEY_EXCHANGE_NOT_OBSERVED: ClassVar[dict[str, str]] = {
        "timed_out": "the key exchange probe timed out",
        "no_answer": "the key exchange probe got no answer",
    }

    # A TLS row whose server closed the connection during the handshake, twice.
    CLOSED_DURING_HANDSHAKE = "the server closed the connection during the handshake"

    # What a TLS row says when the handshake was measured and no certificate was read.
    CERTIFICATE_NOT_READ_NOTE = "not observed: no certificate was read"
    # What a TLS row says when the certificate was read and the connection that validates it
    # gave no answer, by the reason the collector recorded.
    VALIDATION_NOT_OBSERVED: ClassVar[dict[str, str]] = {
        "timed_out": "the connection that checks the certificate timed out",
        "failed": "the connection that checks the certificate failed",
    }

    @classmethod
    def _note_validation_not_observed(
        cls, finding: HostFinding, engine: RuleEngine, explanation: list[str],
    ) -> None:
        """Say so when the certificate was read and its validity could not be checked.

        Validation runs on a second connection. When that connection fails for a reason that
        is not a verdict on the certificate, there is no validation finding, and that must
        not read as a valid certificate. The row gets a "not observed" line and the
        explanation says the score leaves validation out. No points and no band change.
        """
        why = finding.observations.get("certificate_validation_not_observed")
        if not why:
            return
        reason = cls.VALIDATION_NOT_OBSERVED.get(str(why), cls.VALIDATION_NOT_OBSERVED["failed"])
        note = f"{engine.cite(cls.CERTIFICATE_NOT_JUDGED[1])} (not observed: {reason})"
        if note not in finding.rule_findings:
            finding.rule_findings.append(note)
        explanation.append(f"certificate validation not observed ({reason}): this score leaves validation out")

    @classmethod
    def _note_certificate_not_read(
        cls, finding: HostFinding, certs_map: dict[str, CertificateData], engine: RuleEngine,
    ) -> None:
        """Say so when a TLS endpoint answered and the scan read no certificate from it.

        The band comes from the handshake and it stays. Nothing about the certificate was
        judged, though, and no certificate must not read as a clean certificate: the row
        gets a "not observed" line. No points and no band change.
        """
        if any(certs_map.get(fingerprint) for fingerprint in finding.certificate_fingerprints):
            return
        note = f"{engine.cite(cls.CERTIFICATE_NOT_JUDGED[0])} ({cls.CERTIFICATE_NOT_READ_NOTE})"
        if note not in finding.rule_findings:
            finding.rule_findings.append(note)

    # The four IKEv2 tables of a profile, with the place each transform is kept on a finding.
    _IKE_TABLES = (("dh_groups", "key_exchange"), ("encryption", "cipher"), ("prf", "prf"), ("integrity", "mac"))

    @classmethod
    def _name_rejected_transforms(cls, finding: HostFinding, engine: RuleEngine) -> None:
        """Name every IKEv2 transform the profile does not accept for this target.

        A class with the role `not_accepted` is charged where it always was and already keeps
        the gateway out of the "sound" band. This adds no points and moves no band. It says
        which transform it was, so the reader sees the reason beside the band, and it is the
        only place a rejected PRF shows at all, since the PRF has no line in either score.
        One finding per gateway, listing each rejected transform by the name the profile's
        table judged it under.
        """
        rejected: list[str] = []
        for category, role in cls._IKE_TABLES:
            for item in finding.algorithms.get(role, []):
                if not engine.is_not_accepted(item.get("classification")):
                    continue
                bits = finding.observations.get("encryption_key_bits") if category == "encryption" else None
                name = engine.ipsec_listed_as(category, item.get("name"), bits) or str(item.get("name"))
                if name not in rejected:
                    rejected.append(name)
        if not rejected:
            return
        key = "ipsec_transform_not_accepted"
        if not any(cls._tag(item) == key for item in finding.rule_findings):
            finding.rule_findings.append(f"{engine.cite(key)}: {', '.join(rejected)}")

    # What an IKE row says when the gateway sent no list of hashes that could be read.
    IKE_NO_HASH_LIST = "the gateway sent no list of the hashes it allows"

    @classmethod
    def _name_rejected_signature_hashes(cls, finding: HostFinding, engine: RuleEngine) -> None:
        """Name the hashes the gateway allows in signatures that the profile does not accept.

        The list (RFC 7427) says what the gateway allows, not what a connection uses, so this
        adds no points and moves no band. One the profile's table does not list has no verdict.
        No list is "not observed": such a gateway may still sign, with a hash nobody announced.
        """
        if not engine.check_on("ipsec.signature_hashes") or "signature_hashes" not in finding.observations:
            return
        allowed = finding.observations["signature_hashes"]
        named = [name for name in allowed or [] if name != IDENTITY_HASH]
        classed = {name: engine.classify_ipsec("signature_hashes", name) for name in named}
        lines = []
        if rejected := [name for name, given in classed.items() if engine.is_not_accepted(given)]:
            lines.append(f"{engine.cite('ike_signature_hash_not_accepted')}: allowed: {', '.join(rejected)}")
        if unlisted := [name for name, given in classed.items() if given == engine.unknown_class]:
            lines.append(f"{engine.cite('ike_signature_hashes')} (not observed: this profile does not list "
                         f"{', '.join(unlisted)})")
        if not allowed:
            lines.append(f"{engine.cite('ike_signature_hashes')} (not observed: {cls.IKE_NO_HASH_LIST})")
        finding.rule_findings.extend(line for line in lines if line not in finding.rule_findings)

    def _score_domain(self, finding: HostFinding) -> None:
        """Score a domain's email and web transport posture.

        Confidentiality is left unset on purpose: an SPF record says nothing about quantum
        resistance, and putting a number there would imply a measurement we did not make.
        """
        auth_weights = self.weights["authentication"]
        criticality = finding.target.criticality
        auth_multiplier = auth_weights["criticality_multiplier"][criticality]
        finding.confidentiality_score = None
        # Not "unknown": that value means "we could not measure this host", and every report
        # counted these rows as failed scans. Only a domain whose lookups failed is unknown.
        finding.pq_readiness = "not_applicable"

        if finding.not_testable_reason:
            finding.pq_readiness = "unknown"
            why = no_system_resolver() if finding.not_testable_reason == "no_resolver" else "DNS lookups failed"
            finding.authentication_explanation = f"Not measured ({why})."
            return

        # A finding the profile gives points of its own (domain_finding_points) adds those, which
        # may be none; every other one adds validation_failure_penalty.
        own_points = auth_weights.get("domain_finding_points") or {}
        default = auth_weights["validation_failure_penalty"]
        breaches = [(tag, own_points.get(self._tag(tag), default)) for tag in finding.validation_failures]
        auth_score = sum(points for _, points in breaches)
        explanation = [f"{tag} (+{points})" for tag, points in breaches] or ["all observed controls met (+0)"]
        finding.authentication_score = min(auth_weights["cap"], scaled(auth_score, auth_multiplier))
        finding.authentication_explanation = "\n    ".join(explanation) + (
            f"\n    subtotal {auth_score} x criticality {criticality} {auth_multiplier} = {finding.authentication_score}"
        )

    def assign_readiness_band(self, finding: HostFinding) -> None:
        """Place an endpoint on PQScan's 0-5 readiness band.

        Derived from the same evidence as the scores, so it adds no new measurement - what it
        adds is the distinction the raw number hides: an endpoint that CANNOT do post-quantum
        and one that CAN but does not are both "classical", and only the second is a
        configuration change away from done.

        Deliberately not the PKI Consortium's PQCMM. That model rates a named product as
        shipped, and its upper levels require an SBOM, a CBOM, crypto-agility, an HNDL
        register and FIPS or Common Criteria validation - none of which a handshake reveals.

        An endpoint we could not measure gets no band: "unmeasured" is not a posture, and a 0
        would read as a finding.
        """
        model = self.weights.get("readiness_band", {})
        levels = model.get("levels", {})
        if not levels or finding.confidentiality_score is None:
            return
        disqualifiers = set(model.get("disqualifiers", []))
        if disqualifiers.intersection(finding.validation_failures) or (
            model.get("disqualify_obsolete_protocol") and finding.obsolete_tls_only
        ):
            finding.readiness_band = 0
            finding.readiness_band_name = (levels.get(0) or {}).get("name", "Unprotected")
            return
        if finding.pq_readiness == "unknown":
            return
        # The rules at this target's level, since a level may accept different groups.
        engine = self.engine.at(self.engine.resolve_level(finding.target.classification))

        for level in sorted(levels, reverse=True):
            rules = levels[level] or {}
            readiness = rules.get("requires_readiness")
            if readiness and finding.pq_readiness not in readiness:
                continue
            if rules.get("requires_pq_capability") and not self._offers_post_quantum(finding, engine):
                continue
            blocked_by = rules.get("blocked_by_findings")
            if blocked_by and self._unapproved_today(finding, blocked_by, engine):
                continue
            finding.readiness_band = int(level)
            finding.readiness_band_name = rules.get("name")
            return
        finding.readiness_band = 0
        finding.readiness_band_name = (levels.get(0) or {}).get("name", "Unprotected")

    @staticmethod
    def _readiness_finding(
        finding: HostFinding, engine: RuleEngine, state: str | None, algorithms: list[str],
        conf_weights: dict[str, Any], explanation: list[str],
    ) -> int:
        """List the finding the profile attaches to this readiness state, and return the
        points it adds.

        A state can be good enough to keep its band and still need saying: ML-KEM-768 under
        the ISM, which approves it and prefers ML-KEM-1024, or a parameter set a standard
        accepts at one level and not at the target's. The classification's weight is the
        score. The finding adds nothing of its own unless the scoring file lists it under
        `informational`, and then it is a note with a token weight, marked as one.
        """
        key = engine.readiness_finding(state, algorithms)
        if not key:
            return 0
        points = (conf_weights.get("informational") or {}).get(key)
        label = engine.cite(key, "informational" if points is not None else None)
        if label not in finding.rule_findings:
            finding.rule_findings.append(label)
        if points is None:
            return 0
        cap = conf_weights.get("informational_note_cap")
        points = points if cap is None else min(points, cap)
        explanation.append(f"{label} (+{points})")
        return int(points)

    ACCEPTED_GROUPS = "tls.accepted_groups"

    @classmethod
    def _groups_beside_choice(cls, finding: HostFinding, engine: RuleEngine, names: list[str]) -> list[str]:
        """Those of `names` that are not the group the server picks. None where the check is off."""
        if not engine.check_on(cls.ACCEPTED_GROUPS):
            return []
        choice = canonical_group(finding.negotiated_group)
        return [name for name in names if canonical_group(name) != choice]

    @staticmethod
    def _groups_accepted(finding: HostFinding) -> list[str]:
        """Every group the server was seen to accept: on TLS 1.3, and with --deep on TLS 1.2."""
        return list(dict.fromkeys(
            [*finding.groups_supported, *(finding.observations.get("accepted_tls12_groups") or [])]))

    @staticmethod
    def _choice_known(finding: HostFinding) -> bool:
        """Was the group the server picks read? Without it the row is not scored, and the
        findings by class are not raised."""
        return finding.negotiated_group not in (None, "", "unknown")

    @staticmethod
    def _waits_for_clients(finding: HostFinding, engine: RuleEngine) -> str | None:
        """The post-quantum group this server prefers and today's clients do not offer, or None.

        Only where the group today's clients get is accepted too: a server that gives them one
        the profile rejects has a change left to make."""
        group = finding.observations.get("new_client_group")
        if not group or engine.is_not_accepted(engine.classify_key_exchange(finding.negotiated_group)):
            return None
        state = engine.readiness_of(engine.classify_key_exchange(str(group)))
        return str(group) if engine.is_post_quantum_state(state) else None

    @staticmethod
    def _cite_item(engine: RuleEngine, key: str, name: str) -> str:
        """A group or signature scheme a finding names, with the reference that rules it out where
        the profile gives one (`controls`, under "<finding key>.<name>")."""
        return f"{name}{engine.cited(f'{key}.{name}')}"

    def _class_findings(
        self, finding: HostFinding, certs_map: dict[str, CertificateData], engine: RuleEngine,
    ) -> dict[str, list[str]]:
        """The findings the profile attaches to classifications, for what this endpoint
        showed: finding key -> what raised it.

        A key exchange is judged on the one in use: the negotiated group on TLS, the chosen
        group on IKE, and on SSH the method taken as the key exchange. A certificate
        signature is judged on every certificate received, and the key type on the leaf. A TLS
        group accepted beside the one in use is judged on its own class, whatever the class of
        the one in use. SSH host keys, ciphers and MACs are judged on everything the server
        offers, and IKE transforms on the one the responder chose.
        """
        seen: list[tuple[str, str | None, str]] = []
        if finding.service == "ssh":
            taken = finding.negotiated_group
            for table, role, every in (
                ("ssh.key_exchange", "key_exchange", False), ("ssh.host_keys", "signature", True),
                ("ssh.ciphers", "cipher", True), ("ssh.macs", "mac", True),
            ):
                seen += [
                    (table, item.get("classification"), str(item.get("name")))
                    for item in finding.algorithms.get(role, []) if every or item.get("name") == taken
                ]
        elif finding.service == "ipsec":
            for table, role in (
                ("ipsec.dh_groups", "key_exchange"), ("ipsec.encryption", "cipher"),
                ("ipsec.prf", "prf"), ("ipsec.integrity", "mac"),
            ):
                seen += [
                    (table, item.get("classification"), str(item.get("name")))
                    for item in finding.algorithms.get(role, [])
                ]
        elif finding.service == "tls":
            group = finding.negotiated_group
            if group and self._choice_known(finding):
                seen.append(("key_exchange_groups", engine.classify_key_exchange(group), group))
                # The groups accepted beside the one in use, whatever its class.
                seen += [
                    (self.ACCEPTED_GROUPS, engine.classify_key_exchange(name), name)
                    for name in self._groups_beside_choice(finding, engine, self._groups_accepted(finding))
                ]
            # The signature a TLS 1.2 server made in the handshake, where it was read.
            if engine.check_on("tls.signature_scheme") and (
                made := finding.observations.get("tls_signature_scheme_classification")
            ):
                seen.append(("tls.signature_schemes", str(made), str(finding.observations.get("tls_signature_scheme"))))
            for index, fingerprint in enumerate(finding.certificate_fingerprints):
                certificate = certs_map.get(fingerprint)
                if certificate is None:
                    continue
                name = shown_name(certificate)
                seen.append(("signature_patterns", engine.certificate_signature_class(certificate), f"{certificate.sig_algo} on {name}"))
                if index == 0 and certificate.pub_key_algo and engine.check_on("certificate.key_type"):
                    seen.append((
                        "public_key_algorithms", engine.classify_public_key(certificate.pub_key_algo),
                        f"{certificate.pub_key_algo} key of {name}",
                    ))
        raised: dict[str, list[str]] = {}
        for table, classification, detail in seen:
            for key in engine.class_findings(table, classification):
                if detail not in raised.setdefault(key, []):
                    raised[key].append(detail)
        return raised

    def _class_points(
        self, finding: HostFinding, certs_map: dict[str, CertificateData], engine: RuleEngine,
        weights: dict[str, Any], explanation: list[str],
    ) -> int:
        """List the findings raised by classification, once each, and return the points this
        side of the score gives them. A finding has points only where the scoring file gives
        it some under `class_findings`; the class itself is charged where it always was.
        A finding the profile lists as a note is marked informational, and has no points."""
        own = weights.get("class_findings") or {}
        total = 0
        for key, details in self._class_findings(finding, certs_map, engine).items():
            marker = "informational" if engine.is_class_note(key) else None
            label = f"{engine.cite(key, marker)}: {listed(details, ', ')}"
            if not any(self._tag(item) == key for item in finding.rule_findings):
                finding.rule_findings.append(label)
            if key in own:
                total += int(own[key])
                explanation.append(f"{label} (+{own[key]})")
        return total

    @staticmethod
    def _judge_by_role(
        finding: HostFinding, certs_map: dict[str, CertificateData], engine: RuleEngine,
        auth_weights: dict[str, Any], explanation: list[str],
    ) -> int:
        """The limits a profile sets by certificate role, and the points they add.

        The leaf's key size and curve are judged where they always were. This adds the
        intermediate and the root, for a profile that names those roles under
        `certificates`, and how long each judged certificate is valid. Each finding is
        charged once however many certificates raise it. A role the profile has rules for
        that the server did not send is reported as not observed: no points, no band.
        """
        role_rules = engine.rules.get("certificates") or {}
        judged = engine.judged_roles()
        key_rules = engine.rules.get("key_sizes") or {}
        seen: set[str] = set()
        charged: dict[str, int] = {}

        def raise_once(key: str, detail: str, points: int) -> None:
            label = f"{engine.cite(key)}: {detail}"
            before = sum(Scorer._tag(item) == key for item in finding.rule_findings)
            already = bool(before)
            if label not in finding.rule_findings and before < MOST_LISTED:
                finding.rule_findings.append(label)
            if not already and key not in charged and points:
                charged[key] = points
                explanation.append(f"{label} (+{points})")

        for index, fingerprint in enumerate(finding.certificate_fingerprints):
            certificate = certs_map.get(fingerprint)
            if certificate is None:
                continue
            role = engine.certificate_role(index, certificate)
            seen.add(role)
            if role not in judged:
                continue
            limits = role_rules.get(role) or {}
            name = shown_name(certificate)
            if role != "leaf":
                algorithm, bits = canonical_key_type(certificate.pub_key_algo), certificate.pub_key_size
                if (
                    engine.check_on("certificate.key_size") and algorithm in key_rules and bits is not None
                    and bits < engine.minimum_key_bits(algorithm, role)
                ):
                    raise_once(
                        "key_size_below_minimum",
                        f"{role} {name}, {algorithm} {bits} bits, minimum {engine.minimum_key_bits(algorithm, role)}",
                        (auth_weights.get("key_size") or {}).get("below_minimum", 0),
                    )
                allowed = limits.get("allowed_curves")
                if (
                    engine.check_on("certificate.curves") and allowed is not None and certificate.pub_key_curve
                    and canonical_group(certificate.pub_key_curve) not in {canonical_group(curve) for curve in allowed}
                ):
                    raise_once(
                        "classification_curve_violation", f"{role} {name}, {certificate.pub_key_curve}",
                        auth_weights["classification_curve_violation"],
                    )
            minimum_exponent = (key_rules.get(canonical_key_type(certificate.pub_key_algo)) or {}).get("minimum_exponent")
            if (
                engine.check_on("certificate.key_size") and minimum_exponent is not None
                and certificate.pub_key_exponent is not None and certificate.pub_key_exponent < minimum_exponent
            ):
                raise_once(
                    "key_exponent_below_minimum",
                    f"{role} {name}, exponent {certificate.pub_key_exponent}, minimum {minimum_exponent}",
                    (auth_weights.get("key_size") or {}).get("below_minimum", 0),
                )
            barred = [str(item).lower() for item in limits.get("not_accepted_key_types") or []]
            key_type = (canonical_key_type(certificate.pub_key_algo) or "").lower()
            if engine.check_on("certificate.key_type") and barred and key_type:
                if key_type in barred:
                    raise_once(f"{role}_key_type_not_accepted", f"{role} {name}, {certificate.pub_key_algo}", 0)
                elif any(item.startswith(key_type + "-") for item in barred):
                    # The list names parameter sets of this family and the key was read without
                    # one, so the rule cannot be judged. Not a pass and not a finding.
                    note = (
                        f"{engine.cite(role + '_key_type')} (not observed: {certificate.pub_key_algo} key of {name}, "
                        "its parameter set was not read)"
                    )
                    if note not in finding.rule_findings:
                        finding.rule_findings.append(note)
            most = limits.get("max_days")
            if (
                engine.check_on("certificate.validity") and most is not None
                and certificate.not_before is not None and certificate.not_after is not None
            ):
                days = (certificate.not_after - certificate.not_before).days
                if days > most:
                    raise_once(
                        "certificate_validity_too_long", f"{role} {name}, {days} days, limit {most}",
                        auth_weights["certificate_validity_too_long"],
                    )
        if finding.certificate_fingerprints:
            for role in judged:
                if role not in seen and role_rules.get(role):
                    note = f"{engine.cite('certificate_' + role)} (not observed: the server sent no {role} certificate)"
                    if note not in finding.rule_findings:
                        finding.rule_findings.append(note)
        return sum(charged.values())

    @staticmethod
    def _signer(index: int, chain: list[CertificateData]) -> CertificateData | None:
        """The certificate whose key signed the one at `index`, or None when it was not sent.

        A certificate that signs itself is its own. Otherwise it is the one whose subject is
        this one's issuer and whose key made its signature, wherever the server put it, since
        servers do send chains out of order. The name alone is not enough: a CA that changed its
        key has two certificates of one name. Data whose bytes were not read goes by the name,
        and data with no subject (read back from an export) goes by position: the next one.
        """
        certificate = chain[index]
        if certificate.is_self_signed:
            return certificate
        named = Scorer._issuers_by_name(certificate, chain)
        # A server may send any number of one name, and each check costs time, so a few are tried.
        for other in named[:_MOST_SIGNERS_TRIED]:
            if Scorer._made_signature(other, certificate):
                return other
        if named:
            return None
        following = chain[index + 1] if index + 1 < len(chain) else None
        # The same certificate sent twice did not sign itself.
        return following if following is not None and following is not certificate and following.subject is None else None

    @staticmethod
    def _made_signature(signer: CertificateData, certificate: CertificateData) -> bool:
        """Whether the key of `signer`, which has the issuer's name, signed the certificate. The
        signature says so. Where the library cannot check one of its kind, the key identifiers
        do (RFC 5280, 4.2.1.1). Data whose bytes were not read has neither, and goes by name."""
        if signer.der is None or certificate.der is None:
            return True
        if signer.fingerprint_sha256 not in certificate.signature_checks:
            certificate.signature_checks[signer.fingerprint_sha256] = rfc5280.signed_by(certificate.der, signer.der)
        checked = certificate.signature_checks[signer.fingerprint_sha256]
        if checked is None:
            return bool(certificate.signer_key_id) and certificate.signer_key_id == signer.own_key_id
        return checked

    @staticmethod
    def _issuers_by_name(certificate: CertificateData, chain: list[CertificateData]) -> list[CertificateData]:
        return [
            other for other in chain
            if other is not certificate and other.fingerprint_sha256 != certificate.fingerprint_sha256
            and other.subject and other.subject == certificate.issuer
        ]

    @staticmethod
    def _no_signer(index: int, chain: list[CertificateData]) -> str:
        """Why `_signer` found none."""
        if Scorer._issuers_by_name(chain[index], chain):
            return "no certificate sent under its issuer's name is shown to have signed it"
        return "the certificate that signed it was not sent"

    @staticmethod
    def _key_name(certificate: CertificateData) -> str:
        """A certificate's key as the strength tables name it: the curve, or else the key type."""
        return str(
            canonical_group(certificate.pub_key_curve) or canonical_key_type(certificate.pub_key_algo) or "Unknown"
        )

    @staticmethod
    def _judge_hash_strength(
        finding: HostFinding, certs_map: dict[str, CertificateData], engine: RuleEngine,
        auth_weights: dict[str, Any], explanation: list[str],
    ) -> int:
        """Hold the hash of each certificate's signature against the key that signed it.

        The profile's certificate_hash_strength names the hashes strong enough for each key. A
        signature that names no hash (Ed448, ML-DSA) has its own inside and is not asked. A
        signing key that was not sent, or that the table does not list, is not observed.
        Charged once however many certificates raise it.
        """
        if not engine.check_on("certificate.hash_strength"):
            return 0
        table = {
            str(canonical_group(canonical_key_type(str(key)))).lower(): {str(name).lower() for name in names or []}
            for key, names in (engine.rules.get("certificate_hash_strength") or {}).items()
        }
        chain = [certs_map[item] for item in finding.certificate_fingerprints if item in certs_map]
        weak: list[str] = []
        unread: list[str] = []
        for index, certificate in enumerate(chain):
            if not certificate.sig_hash:
                continue
            name = f"{engine.certificate_role(index, certificate)} {shown_name(certificate)}"
            signer = Scorer._signer(index, chain)
            if signer is None:
                unread.append(f"{name}, {Scorer._no_signer(index, chain)}")
                continue
            key = Scorer._key_name(signer)
            # The row of the largest size this key reaches ("RSA 7680"), else the row of its type.
            reached = [
                int(row.rpartition(" ")[2]) for row in table
                if row.rpartition(" ")[0] == key.lower() and row.rpartition(" ")[2].isdigit()
                and signer.pub_key_size is not None and int(row.rpartition(" ")[2]) <= signer.pub_key_size
            ]
            accepted = table.get(f"{key.lower()} {max(reached)}" if reached else key.lower())
            if accepted is None:
                unread.append(f"{name}, signed by a key the profile gives no strength for ({key})")
            elif certificate.sig_hash.lower() not in accepted:
                weak.append(f"{name}, {certificate.sig_hash} signed by a {key} key")
        points = 0
        if weak:
            label = f"{engine.cite('certificate_hash_below_key_strength')}: {listed(weak)}"
            points = int(auth_weights["certificate_hash_below_key_strength"])
            finding.rule_findings.append(label)
            explanation.append(f"{label} (+{points})")
        if unread:
            finding.rule_findings.append(
                f"{engine.cite('certificate_hash_strength')} (not observed: {listed(unread)})"
            )
        return points

    @staticmethod
    def _key_strength(certificate: CertificateData, table: dict[str, Any]) -> int | None:
        """The strength in bits of a certificate's key by certificate_key_strength, or None when
        the table does not list it or its size was not read. A size between two entries has the
        strength of the lower one, and a size below them all has none, 0."""
        name = Scorer._key_name(certificate).lower()
        for curve, strength in (table.get("curves") or {}).items():
            if str(canonical_group(curve)).lower() == name:
                return int(strength)
        for key, sizes in (table.get("sizes") or {}).items():
            if str(canonical_key_type(key)).lower() == name and certificate.pub_key_size is not None:
                return max((int(value) for size, value in sizes.items() if int(size) <= certificate.pub_key_size), default=0)
        return None

    @staticmethod
    def _judge_issuer_strength(
        finding: HostFinding, certs_map: dict[str, CertificateData], engine: RuleEngine,
        auth_weights: dict[str, Any], explanation: list[str],
    ) -> int:
        """Hold the key that signed each certificate against the key in it.

        A certificate that signs itself is not asked: it is one key. A signing key that was
        not sent, or a key of either side that certificate_key_strength does not list, is not
        observed. Charged once however many certificates raise it.
        """
        if not engine.check_on("certificate.issuer_strength"):
            return 0
        table = engine.rules.get("certificate_key_strength") or {}
        chain = [certs_map[item] for item in finding.certificate_fingerprints if item in certs_map]

        def shown(certificate: CertificateData) -> str:
            key = Scorer._key_name(certificate)
            return key if certificate.pub_key_curve or certificate.pub_key_size is None else f"{key} {certificate.pub_key_size}"

        weak: list[str] = []
        unread: list[str] = []
        for index, certificate in enumerate(chain):
            if certificate.is_self_signed:
                continue
            name = f"{engine.certificate_role(index, certificate)} {shown_name(certificate)}"
            signer = Scorer._signer(index, chain)
            if signer is None:
                unread.append(f"{name}, {Scorer._no_signer(index, chain)}")
                continue
            own, signing = Scorer._key_strength(certificate, table), Scorer._key_strength(signer, table)
            if own is None or signing is None:
                missing = dict.fromkeys(shown(item) for item, bits in ((certificate, own), (signer, signing)) if bits is None)
                unread.append(f"{name}, the profile gives no strength for {' or '.join(missing)}")
            elif signing < own:
                weak.append(f"{name}, {shown(certificate)} signed by {shown(signer)}")
        points = 0
        if weak:
            label = f"{engine.cite('certificate_issuer_weaker_than_key')}: {listed(weak)}"
            points = int(auth_weights["certificate_issuer_weaker_than_key"])
            finding.rule_findings.append(label)
            explanation.append(f"{label} (+{points})")
        if unread:
            finding.rule_findings.append(
                f"{engine.cite('certificate_issuer_strength')} (not observed: {listed(unread)})"
            )
        return points

    @staticmethod
    def _judge_certificate_form(
        finding: HostFinding, certs_map: dict[str, CertificateData], engine: RuleEngine,
        auth_weights: dict[str, Any], explanation: list[str],
    ) -> int:
        """Two rules on what a certificate says, for every certificate the server sends: those of
        RFC 5280 its bytes show, and a CRL or OCSP address to ask whether it was revoked. A
        self-signed certificate is not asked for an address: nobody above it can revoke it.
        Each finding is charged once however many certificates raise it.
        """
        chain = [certs_map[item] for item in finding.certificate_fingerprints if item in certs_map]
        names = [
            f"{engine.certificate_role(index, item)} {shown_name(item)}" for index, item in enumerate(chain)
        ]
        broken: list[str] = []
        unread: list[str] = []
        no_address: list[str] = []
        address_unread: list[str] = []
        signers = [Scorer._signer(index, chain) for index, item in enumerate(chain) if not item.is_self_signed]
        for index, (name, certificate) in enumerate(zip(names, chain, strict=True)):
            if certificate.rfc5280_problems is None:
                unread.append(name)
            else:
                rules = list(certificate.rfc5280_problems)
                if not certificate.is_ca and any(signer is certificate for signer in signers):
                    rules.append(rfc5280.NOT_A_CA)
                if index == 0 and not certificate.sans:
                    rules.append(rfc5280.NO_HOST_NAME)
                if rules:
                    broken.append(f"{name}, {', '.join(rules)}")
            if not certificate.is_self_signed:
                if certificate.revocation_address is None:
                    address_unread.append(name)
                elif not certificate.revocation_address and not certificate.no_revocation_available:
                    no_address.append(name)
        points = 0
        for check, key, note, found, missing in (
            ("certificate.rfc5280", "certificate_not_rfc5280", "certificate_rfc5280", broken, unread),
            ("certificate.revocation_address", "certificate_no_revocation_address", "certificate_revocation_address",
             no_address, address_unread),
        ):
            if not engine.check_on(check):
                continue
            if found:
                label = f"{engine.cite(key)}: {listed(found)}"
                points += int(auth_weights[key])
                finding.rule_findings.append(label)
                explanation.append(f"{label} (+{auth_weights[key]})")
            if missing:
                finding.rule_findings.append(
                    f"{engine.cite(note)} (not observed: the certificate itself was not read: "
                    f"{listed(missing)})"
                )
        return points

    OLDER_VERSION_ACCEPTED = "unapproved_tls_version_accepted"

    def list_validation_failures(self, finding: HostFinding) -> None:
        """Add what the probes found wrong to the endpoint's list of findings, once each.

        `validation_failures` holds what a probe observed, by key. `rule_findings` is what
        the reports show. Every caller used to copy one into the other by exact text, and
        the same finding then appeared twice wherever the scorer had already listed it with
        its reference: `no_tls_offered (ISM-1139)` and `no_tls_offered` side by side. A
        failure the scorer had not listed went in bare, so `ssh_version_not_approved`
        was shown without the reference the profile has for it.

        A failure the scorer already listed is not listed again. Any other is added once,
        with its reference when the profile gives one. Two failures of the same kind with
        different detail are both kept.
        """
        engine = self.engine.at(self.engine.resolve_level(finding.target.classification))
        already = {self._tag(item) for item in finding.rule_findings}
        for failure in finding.validation_failures:
            tag = self._tag(failure)
            if tag in already:
                continue
            label = engine.cite(failure) if failure == tag else failure
            scheme = finding.observations.get("tls_signature_scheme")
            if failure == "tls_signature_not_accepted" and scheme:
                label = f"{label}: {self._cite_item(engine, tag, str(scheme))}"
            if label not in finding.rule_findings:
                finding.rule_findings.append(label)

    @staticmethod
    def _tag(label: str) -> str:
        """The finding key of a label: the part before any space, colon or bracket."""
        return re.split(r"[\s:(]", label, maxsplit=1)[0]

    @staticmethod
    def _unapproved_today(finding: HostFinding, tags: list[str], engine: RuleEngine) -> list[str]:
        """What puts this endpoint behind TODAY, as opposed to behind 2030.

        This used to be read off the scores, which was wrong twice over. The scores carry the
        classical key exchange penalty, so a sound TLS 1.3 server already sits at 100 before
        anything else; and they carry the criticality multiplier, so the same server was
        "Sound classical" in a CSV marked low and "Dated" in one marked medium. A band is a
        statement about the endpoint, so it is decided by what was found on it.

        Matches each finding by its tag, the part before any space, colon or bracket, so
        `symmetric_not_approved` never matches `symmetric_not_approved_after_2030`.
        """
        wanted = set(tags)
        found = [
            tag for item in [*finding.rule_findings, *finding.validation_failures]
            if (tag := re.split(r"[\s:(]", item, maxsplit=1)[0]) in wanted
        ]
        # SSH and IPsec list every algorithm with its classification. One that is not approved
        # at all is the same evidence, whichever finding name a probe gave it.
        found += [
            f"{role} {item.get('name')}"
            for role, entries in (finding.algorithms or {}).items()
            for item in entries
            if engine.is_not_accepted(item.get("classification"))
        ]
        return found

    def breaches(self, finding: HostFinding) -> list[str]:
        """What this endpoint carries that the profile's band rules count against the sound
        band, whatever band it is in, and also when it has none.

        The sound band is the lowest band a finding can keep an endpoint out of: the lowest
        one with `blocked_by_findings`. Above it a band is decided by the key exchange, so an
        endpoint that negotiates post-quantum keeps its band with a rejected cipher beside
        it. This asks the question the band no longer asks there. What takes an endpoint to
        the bottom band counts too: a disqualifier, or nothing but an obsolete protocol.

        So does a verdict of certificate validation: expired, issued for another host, not
        trusted, and the rest of VALIDATION_FINDINGS. No band rule names those, and each is
        a failure today. Only a verdict counts. A certificate that was not read, or was read
        and not validated, is unknown, and unknown is never a breach: certificate_not_judged
        says so instead.
        """
        model = self.weights.get("readiness_band", {})
        carried = [tag for tag in model.get("disqualifiers", []) if tag in finding.validation_failures]
        if model.get("disqualify_obsolete_protocol") and finding.obsolete_tls_only:
            carried.append(f"obsolete_tls ({finding.max_supported_tls})")
        blockers = self._sound_band_blockers()
        if blockers:
            engine = self.engine.at(self.engine.resolve_level(finding.target.classification))
            carried += self._unapproved_today(finding, blockers, engine)
        carried += [
            item if self._tag(item) != revocation.FINDING else revocation.FINDING
            for item in finding.validation_failures if self._tag(item) in (*VALIDATION_FINDINGS, revocation.FINDING)
        ]
        return list(dict.fromkeys(carried))

    def _sound_band_blockers(self) -> list[str]:
        """The sound band's blocked_by_findings: the lowest band that has the list."""
        levels = self.weights.get("readiness_band", {}).get("levels", {})
        sound = next((level for level in sorted(levels) if (levels[level] or {}).get("blocked_by_findings")), None)
        return [str(tag) for tag in levels[sound]["blocked_by_findings"]] if sound is not None else []

    def breach_keys(self) -> set[str]:
        """The finding keys that are breaches by name: what --fail-on-breach fails on, read
        one finding at a time. A disqualifier, a finding the sound band's blocked_by_findings
        names, a verdict of certificate validation, an obsolete protocol where the profile
        disqualifies it, and the breaches common.yaml lists that no band rule names."""
        model = self.weights.get("readiness_band", {})
        keys = {str(tag) for tag in model.get("disqualifiers", [])}
        keys |= set(self._sound_band_blockers()) | {*VALIDATION_FINDINGS, revocation.FINDING} | set(sarif_also_breach())
        if model.get("disqualify_obsolete_protocol"):
            keys.add("obsolete_tls")
        return keys

    def finding_kind(self, label: str) -> str:
        """What a finding is, for its SARIF level: not_observed, note, breach or finding.

        A "not observed" line says what the scan did not see, and a note is marked
        informational by the profile. Neither is good or bad. A breach is one by its key,
        whatever the endpoint's score. Everything else is a finding.
        """
        if "(not observed" in label:
            return "not_observed"
        if "informational)" in label:
            return "note"
        return "breach" if self._tag(label) in self.breach_keys() else "finding"

    def certificate_not_judged(self, finding: HostFinding) -> bool:
        """Whether this endpoint says its certificate was not read, or not validated. Then
        validation gave no verdict either way, and a gate that reads verdicts has not
        judged the certificate."""
        return any(
            self._tag(item) in self.CERTIFICATE_NOT_JUDGED and "(not observed" in item
            for item in finding.rule_findings
        )

    @staticmethod
    def _offers_post_quantum(finding: HostFinding, engine: RuleEngine) -> bool:
        """Does this endpoint accept a post-quantum key exchange the profile would count,
        which it is not choosing to use?

        This is the whole point of the capability probe. A server with X25519MLKEM768 in its
        group list but x25519 in its ServerHello is one preference line away from compliant,
        and telling those apart from a server with no support at all is the difference
        between a morning's work and a procurement cycle.

        Being post-quantum is not enough. The group must be one the profile gives a
        post-quantum state to, the same test the negotiated group gets. A server whose only
        post-quantum group is one the profile rejects, such as ML-KEM-512 under the ISM, is
        not one setting away from anything: preferring that group changes nothing.
        """
        candidates = list(finding.groups_supported or []) + list(finding.pq_groups_supported or [])
        return any(
            is_post_quantum(name)
            and engine.is_post_quantum_state(engine.readiness_of(engine.classify_key_exchange(name)))
            for name in candidates
        )

    def calculate_scores(self, finding: HostFinding, certs_map: dict[str, CertificateData], engine: RuleEngine) -> None:
        """Score one endpoint and list its findings, the notes last.

        A note is the least urgent line a row carries. A report that has room for a few
        findings only then drops the note, and not a breach or a "not observed" line.
        """
        self._score(finding, certs_map, engine)
        if finding.service == "tls":
            self._note_probes_not_heard(finding, engine.for_target(finding.target))
        notes = [
            item for item in finding.rule_findings
            if engine.is_class_note(self._tag(item))
            or (self._tag(item) == self.OLDER_VERSION_ACCEPTED and self.finding_kind(item) == "note")
        ]
        if notes:
            finding.rule_findings = [item for item in finding.rule_findings if item not in notes] + notes

    @staticmethod
    def _names(names: list[str]) -> tuple[str, str]:
        """('the probe for A', 'A') or ('the probes for A, B', 'A, B')."""
        joined = ", ".join(names)
        return (f"the probe for {joined}" if len(names) == 1 else f"the probes for {joined}"), joined

    def _note_probes_not_heard(self, finding: HostFinding, engine: RuleEngine) -> None:
        """Say so on a TLS row when a probe that decides part of the result got no answer.

        The post-quantum group probes: the group in use is classical and no probe found a
        post-quantum one, but one or more of those probes got no answer, so whether the
        server could use one is not known. The band stays where the groups that answered put
        it. And --deep: a single-suite offer with no answer is not a refusal. No points.
        """
        unheard = finding.observations.get("post_quantum_support_not_observed") or []
        if unheard:
            probes, _ = self._names([str(group) for group in unheard])
            note = f"{engine.cite('post_quantum_support')} (not observed: {probes} got no answer)"
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)
        versions = finding.observations.get("older_versions_not_observed") or []
        if versions:
            probes, _ = self._names([str(version) for version in versions])
            note = f"{engine.cite('accepted_versions')} (not observed: {probes} got no answer)"
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)
        self._note_groups_not_heard(finding, engine)
        if finding.observations.get("new_client_group_not_observed"):
            note = (f"{engine.cite('key_exchange_waits_for_clients')} (not observed: the probe that offers the "
                    "new hybrid got no answer, so whether the server prefers it is not known)")
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)
        if finding.observations.get("dh_prime_status") == "not_observed":
            why = finding.observations.get("dh_prime_reason") or "the server's prime was not read"
            note = f"{engine.cite('dh_prime')} (not observed: {why})"
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)
        answers = finding.observations.get("accepted_encrypt_then_mac") or {}
        if unheard := sorted(suite for suite, taken in answers.items() if taken is None):
            questions = "question" if len(unheard) == 1 else "questions"
            note = (f"{engine.cite('encrypt_then_mac')} (not observed: the {questions} for "
                    f"{', '.join(unheard)} got no answer)")
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)
        if "accepted_dhe_group" in finding.observations and not finding.observations["accepted_dhe_group"]:
            note = f"{engine.cite('accepted_suites')} (not observed: the DH modulus of the accepted DHE suites was not read)"
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)
        if finding.observations.get("accepted_suites_tls12_not_observed"):
            note = f"{engine.cite('accepted_suites')} (not observed: the TLS 1.2 probe got no answer)"
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)
        suites = finding.observations.get("accepted_suites_not_observed") or []
        if suites:
            if finding.observations.get("accepted_suites_none_answered"):
                why = "no single-suite probe got an answer"
            else:
                probes, _ = self._names([str(name) for name in suites])
                why = f"the single-suite {probes.removeprefix('the ')} got no answer"
            note = f"{engine.cite('accepted_suites')} (not observed: {why})"
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)

    def _note_groups_not_heard(self, finding: HostFinding, engine: RuleEngine) -> None:
        """Say which groups the server may accept and the scan cannot tell. On TLS 1.3, those
        whose probe got no answer, or none that could be read, where accepting the group would
        be a finding. Below it the groups are asked for one by one with --deep only, and a group
        with no clear answer there is named the same way."""
        if not engine.check_on(self.ACCEPTED_GROUPS):
            return
        version = finding.tls_version or finding.max_supported_tls
        accepted = self._groups_accepted(finding)

        def unheard(key: str) -> list[str]:
            return [
                name for name in self._groups_beside_choice(finding, engine, finding.observations.get(key) or [])
                if name not in accepted and (
                    engine.is_not_accepted(engine.classify_key_exchange(name)) or (
                        self._choice_known(finding)
                        and engine.class_findings(self.ACCEPTED_GROUPS, engine.classify_key_exchange(name))
                    )
                )
            ]

        reasons: list[str] = []
        if version and version != "TLSv1.3" and "accepted_tls12_groups" not in finding.observations:
            reasons.append("below TLS 1.3, groups are asked for one by one with --deep only")
        if silent := unheard("accepted_groups_unanswered"):
            reasons.append(f"{self._names(silent)[0]} got no answer")
        if unclear := unheard("accepted_tls12_groups_unanswered"):
            reasons.append(f"{self._names(unclear)[0]} on TLS 1.2 got no clear answer")
        for why in reasons:
            note = f"{engine.cite('accepted_groups')} (not observed: {why})"
            if note not in finding.rule_findings:
                finding.rule_findings.append(note)

    def _score(self, finding: HostFinding, certs_map: dict[str, CertificateData], engine: RuleEngine) -> None:
        # From here on `engine` is the rules at this target's level, and the target carries
        # the level it was judged at.
        engine = engine.for_target(finding.target)
        conf_weights = self.weights["confidentiality"]
        auth_weights = self.weights["authentication"]
        criticality = finding.target.criticality
        conf_multiplier = conf_weights["criticality_multiplier"][criticality]
        auth_multiplier = auth_weights["criticality_multiplier"][criticality]
        if finding.service == "ssh":
            self._score_ssh(finding, engine)
            return
        if finding.service == "ipsec":
            self._score_ipsec(finding, engine)
            return
        if finding.service == "domain":
            self._score_domain(finding)
            return
        tls_rules = engine.rules.get("tls", {})
        protocol_weights = conf_weights.get("protocol", {})
        confidentiality_findings: list[tuple[str, int]] = []
        # Each check below runs only if the profile switches it on. A check that is off
        # raises no finding and costs no points; the report lists it as not assessed.
        if (
            engine.check_on("tls.version")
            and finding.tls_version and finding.tls_version not in tls_rules["approved_versions"]
        ):
            confidentiality_findings.append((engine.cite("tls_version_not_approved"), protocol_weights["tls_version_not_approved"]))
        # An older version the server still accepts beside the one it negotiates. Points where
        # the scoring file gives them; without points it is a note.
        older = [str(version) for version in finding.observations.get("older_versions_accepted") or []]
        if engine.check_on("tls.accepted_versions") and older:
            points = protocol_weights.get(self.OLDER_VERSION_ACCEPTED)
            label = engine.cite(self.OLDER_VERSION_ACCEPTED, "informational" if points is None else None)
            label = f"{label}: {', '.join(older)}"
            if points is not None:
                confidentiality_findings.append((label, points))
            elif label not in finding.rule_findings:
                finding.rule_findings.append(label)
        prime_finding = {
            "not_safe": "dh_prime_not_safe", "bad_generator": "dh_generator_not_accepted",
        }.get(str(finding.observations.get("dh_prime_status")))
        if engine.check_on("tls.dh_safe_prime") and prime_finding:
            # The prime was read off the wire, so it is named by its size: the key exchange in
            # use, or with --deep the DHE the server accepts beside it.
            measured = MEASURED_DHE.fullmatch(
                finding.observations.get("dh_prime_accepted") or finding.negotiated_group or "")
            label = engine.cite(prime_finding) + (f": {measured[1]}-bit prime" if measured else "")
            confidentiality_findings.append((label, protocol_weights[prime_finding]))
        # The groups the server accepts beside the one it picks. Points where the scoring file
        # gives them, once for the host. Each group carries its own reference where it has one.
        barred = [
            self._cite_item(engine, "unapproved_group_accepted", name)
            for name in self._groups_beside_choice(finding, engine, self._groups_accepted(finding))
            if engine.is_not_accepted(engine.classify_key_exchange(name))
        ]
        if barred:
            label = f"{engine.cite('unapproved_group_accepted')}: {', '.join(barred)}"
            points = protocol_weights.get("unapproved_group_accepted")
            if points is not None:
                confidentiality_findings.append((label, points))
            elif label not in finding.rule_findings:
                finding.rule_findings.append(label)
        cipher_name = cipher_match_name(finding.cipher_suite)
        symmetric = tls_rules.get("symmetric", {})
        if engine.check_on("tls.cipher_family") and cipher_name and not engine.in_required_family("tls", cipher_name):
            confidentiality_findings.append((engine.cite("cipher_not_aes_gcm"), protocol_weights["cipher_not_aes_gcm"]))
        # A cipher in the profile's best classification is clean. Any other classification is
        # a finding named after it: `symmetric_not_approved_after_2030` under the ISM. The
        # name is built from the profile's word, so another standard's reads in its own.
        for classification in engine.classes[1:] if engine.check_on("tls.symmetric") else []:
            if any(token and token in cipher_name for token in symmetric.get(classification, [])):
                key = f"symmetric_{classification.lower()}"
                confidentiality_findings.append((engine.cite(key), protocol_weights[key]))
        if engine.check_on("tls.symmetric") and any(
            token and token in cipher_name for token in symmetric.get(schema.NO_ENCRYPTION, [])
        ):
            # Nothing weaker exists, so this alone must reach the cap.
            confidentiality_findings.append((engine.cite("no_encryption"), protocol_weights["no_encryption"]))
        if (
            engine.check_on("tls.forward_secrecy")
            and cipher_name
            and finding.tls_version != "TLSv1.3"
            and not any(token in cipher_name for token in ("ecdhe", "dhe"))
        ):
            confidentiality_findings.append((engine.cite("no_forward_secrecy"), protocol_weights["no_forward_secrecy"]))
        # The exact suite, where the standard lists the suites it accepts by name. The other
        # checks judge what is inside a suite; this one judges the name. A version the
        # profile gives no list for has no accepted suite, and a name this tool cannot
        # bring to its IANA form is on no list.
        if (
            engine.check_on("tls.cipher_suites") and finding.cipher_suite and finding.tls_version
            and not engine.suite_accepted(finding.cipher_suite, finding.tls_version)
        ):
            shown = suite_iana_name(finding.cipher_suite) or finding.cipher_suite
            confidentiality_findings.append((
                f"{engine.cite('cipher_suite_not_accepted')}: {shown}",
                protocol_weights["cipher_suite_not_accepted"],
            ))
        # A CBC suite below TLS 1.3, where the standard takes one only with encrypt-then-MAC.
        # The probe asks the server in a hello of its own. No answer is not a pass and not a
        # breach: it is reported as not observed.
        if engine.asks_encrypt_then_mac(finding.cipher_suite, finding.tls_version):
            taken = finding.observations.get("encrypt_then_mac")
            if taken is False:
                confidentiality_findings.append((
                    engine.cite("cbc_without_encrypt_then_mac"), protocol_weights["cbc_without_encrypt_then_mac"],
                ))
            elif taken is None:
                note = f"{engine.cite('encrypt_then_mac')} (not observed: the server did not answer the question)"
                if note not in finding.rule_findings:
                    finding.rule_findings.append(note)
        # What the server ACCEPTS, not just what it prefers. A downgrade attack does not ask
        # the server for its favourite suite.
        accepted = [cipher_match_name(name) for name in finding.accepted_cipher_suites]
        barred_suites = engine.barred_accepted_suites(finding)
        if weak := barred_suites.get("unapproved_cipher_accepted"):
            # A DHE suite barred for its modulus also cites the control that sets the size.
            sized = engine.accepted_dhe_below_minimum(finding) and any(uses_dhe(name) for name in weak)
            size_control = engine.reference("unapproved_cipher_accepted.dhe_modulus") if sized else None
            confidentiality_findings.append((
                f"{engine.cite('unapproved_cipher_accepted', size_control)}: {len(weak)} suite(s)",
                protocol_weights["unapproved_cipher_accepted"],
            ))
        # ISM-1369: an approved cipher in another mode, such as AES-CBC. The picked suite is
        # judged above; this is one the server still uses when a client asks for it.
        if outside := barred_suites.get("accepted_cipher_not_aes_gcm"):
            confidentiality_findings.append((
                f"{engine.cite('accepted_cipher_not_aes_gcm')}: {', '.join(outside)}",
                protocol_weights["accepted_cipher_not_aes_gcm"],
            ))
        # NCS2-4-3-3 footnote 24, for a CBC suite the server accepts beside its pick and the
        # profile lists (--deep). The points of the picked suite's finding: the client chooses.
        if engine.check_on("tls.encrypt_then_mac"):
            answers = finding.observations.get("accepted_encrypt_then_mac") or {}
            if without := sorted(suite for suite, taken in answers.items() if taken is False):
                confidentiality_findings.append((
                    f"{engine.cite('accepted_cbc_without_encrypt_then_mac')}: {', '.join(without)}",
                    protocol_weights["accepted_cbc_without_encrypt_then_mac"],
                ))
        # ISM-1372 and ISM-1453: RSA key transport carries no forward secrecy. A server can
        # prefer ECDHE and still accept a static-RSA suite, which defeats both controls.
        if engine.check_on("tls.forward_secrecy") and any(
            name.startswith("tls_rsa_with") or "_rsa_export_" in name
            for name in accepted
        ):
            confidentiality_findings.append((
                engine.cite("static_rsa_key_transport_accepted"),
                protocol_weights["no_forward_secrecy"],
            ))
        for name, _ in confidentiality_findings:
            if name not in finding.rule_findings:
                finding.rule_findings.append(name)
        # Only a STRONGER capability is a finding. ffdhe2048 and x25519 are both
        # NOT_APPROVED_AFTER_2030, so "supports ffdhe2048 as well as x25519" tells a reader
        # nothing and previously produced misleading advice.
        waits_for_clients = self._waits_for_clients(finding, engine)
        if (
            engine.check_on("tls.capability") and not waits_for_clients
            and finding.best_supported_group and finding.best_supported_group != finding.negotiated_group
        ):
            best = engine.preference(engine.classify_key_exchange(finding.best_supported_group))
            current = engine.preference(engine.classify_key_exchange(finding.negotiated_group))
            if best < current:
                finding.capability_exceeds_default = True
                finding.rule_findings.append("capability_exceeds_default_negotiation")
        protocol_penalty = sum(weight for _, weight in confidentiality_findings)
        protocol_explanation = [f"{name} (+{weight})" for name, weight in confidentiality_findings]

        if "no_tls_offered" in finding.validation_failures:
            # Plaintext on the wire. There is no key exchange to classify and nothing about
            # it is post-quantum, so it scores as the worst case rather than as unmeasured.
            finding.confidentiality_score = conf_weights["cap"]
            finding.pq_status = "not_supported"
            finding.pq_readiness = engine.classical_state
            finding.confidentiality_explanation = (
                "no_tls_offered: the service refused to upgrade to TLS, so traffic is "
                f"unencrypted{engine.cited('no_tls_offered')}. Scored at the cap ({conf_weights['cap']})."
            )
            finding.rule_findings.append(engine.cite("no_tls_offered"))
        elif finding.obsolete_tls_only:
            # First on the row: no other change helps before the server speaks a current version. It is
            # what the advice, SARIF, JSON and Markdown read, so it is listed here and not when shown.
            if finding.obsolete_tls and finding.obsolete_tls not in finding.rule_findings:
                finding.rule_findings.insert(0, finding.obsolete_tls)
            worst = engine.worst_class
            conf_score = conf_weights["no_pq_group_offered"] + conf_weights["key_exchange"][worst] + protocol_penalty
            finding.confidentiality_score = min(conf_weights["cap"], scaled(conf_score, conf_multiplier))
            finding.pq_status = "not_supported"
            # Measured, and the answer is no. Post-quantum key exchange requires TLS 1.3, so
            # a host stuck below it is classical with certainty, not unmeasured.
            finding.pq_readiness = engine.classical_state
            finding.confidentiality_explanation = (
                f"obsolete_tls ({finding.max_supported_tls}):\n"
                f"    key exchange -> {worst} (+{conf_weights['key_exchange'][worst]})\n"
                f"    pq_state not_supported (+{conf_weights['no_pq_group_offered']})\n"
                + "\n".join(f"    {line}" for line in protocol_explanation) + "\n"
                f"    subtotal {conf_score} x criticality {criticality} {conf_multiplier} = {finding.confidentiality_score}"
            )
        elif finding.negotiated_group == "unknown" or finding.pq_status == "not_determinable":
            finding.confidentiality_score = None
            finding.pq_readiness = "unknown"
            finding.confidentiality_explanation = "Not measured (undetermined group or connection failed)."
            if finding.not_testable_reason == CLOSED_DURING_HANDSHAKE:
                finding.confidentiality_explanation = f"Not measured ({self.CLOSED_DURING_HANDSHAKE})."
            why = finding.observations.get("key_exchange_not_observed")
            if why and finding.negotiated_group == "unknown":
                # The handshake answered and the probe that reads the group did not. The
                # row says so: unknown, and why, and the reason is the network, not the server.
                reason = self.KEY_EXCHANGE_NOT_OBSERVED.get(str(why), self.KEY_EXCHANGE_NOT_OBSERVED["no_answer"])
                note = f"{engine.cite('key_exchange')} (not observed: {reason})"
                if note not in finding.rule_findings:
                    finding.rule_findings.append(note)
                finding.confidentiality_explanation = f"Not measured ({reason})."
        else:
            cls = engine.classify_key_exchange(finding.negotiated_group)
            if engine.is_not_accepted(cls) and not any(
                item.startswith("key_exchange_not_approved") for item in finding.rule_findings
            ):
                # Scored already; named here so the finding, and the band, can see it.
                finding.rule_findings.append(engine.cite("key_exchange_not_approved"))
            finding.pq_readiness = engine.readiness_of(cls)
            conf_score = conf_weights["key_exchange"][cls]
            ex = [f"key exchange {finding.negotiated_group} -> {cls} (+{conf_score})"]
            ex.extend(protocol_explanation)

            if finding.pq_status == "not_supported":
                conf_score += conf_weights["no_pq_group_offered"]
                ex.append(f"pq_state not_supported (+{conf_weights['no_pq_group_offered']})")
            conf_score += self._readiness_finding(
                finding, engine, finding.pq_readiness, [finding.negotiated_group or ""], conf_weights, ex,
            )
            conf_score += self._class_points(finding, certs_map, engine, conf_weights, ex)

            lifetime = finding.target.data_lifetime_years
            if lifetime > 10:
                conf_score += conf_weights["data_lifetime_years"]["over_10"]
                ex.append(f"data_lifetime > 10y (+{conf_weights['data_lifetime_years']['over_10']})")
            elif lifetime >= 5:
                conf_score += conf_weights["data_lifetime_years"]["5_to_10"]
                ex.append(f"data_lifetime > 5y (+{conf_weights['data_lifetime_years']['5_to_10']})")
            conf_score += protocol_penalty

            finding.confidentiality_score = min(conf_weights["cap"], scaled(conf_score, conf_multiplier))
            finding.confidentiality_explanation = "\n    ".join(ex) + f"\n    subtotal {conf_score} x criticality {criticality} {conf_multiplier} = {finding.confidentiality_score}"
            if waits_for_clients:
                # The score is about the traffic of today's clients, so it stays. The state, the band
                # and the advice are about the server, and it has nothing left to change here.
                finding.pq_readiness = engine.readiness_of(engine.classify_key_exchange(waits_for_clients))
                finding.rule_findings.append(
                    f"{engine.cite('key_exchange_waits_for_clients', 'informational')}: picks {waits_for_clients} for a "
                    f"client that offers it; today's browsers do not offer it and get {finding.negotiated_group}"
                )

        if finding.obsolete_tls_only:
            finding.chain_classification = engine.unknown_class
            finding.chain_classification_reason = f"obsolete_tls ({finding.max_supported_tls})"
            obsolete_penalty = auth_weights.get("obsolete_tls_penalty", 40)
            finding.authentication_score = min(auth_weights["cap"], scaled(obsolete_penalty, auth_multiplier))
            finding.authentication_explanation = f"obsolete_tls review penalty ({obsolete_penalty}) x criticality {criticality} {auth_multiplier} = {finding.authentication_score}"
            self._note_certificate_not_read(finding, certs_map, engine)
            return

        if not finding.certificate_fingerprints:
            finding.chain_classification = None
            finding.authentication_score = None
            finding.authentication_explanation = "No certificates collected."
            # A server that offered no TLS has no certificate to read, and an endpoint that
            # was not measured says so already. The line is for a handshake that was measured.
            if finding.confidentiality_score is not None and "no_tls_offered" not in finding.validation_failures:
                self._note_certificate_not_read(finding, certs_map, engine)
            return
        self._note_certificate_not_read(finding, certs_map, engine)

        if len(finding.certificate_fingerprints) == 1:
            leaf_cert = certs_map.get(finding.certificate_fingerprints[0])
            if leaf_cert and leaf_cert.is_self_signed:
                if "self_signed" not in finding.validation_failures:
                    finding.validation_failures.append("self_signed")
            else:
                if "incomplete_chain" not in finding.validation_failures:
                    finding.validation_failures.append("incomplete_chain")
            finding.chain_classification = engine.unknown_class
            finding.chain_classification_reason = "Single certificate; chain not established"

        auth_score = 0
        weakest_signature: CertificateData | None = None
        weakest_signature_class = engine.best_class
        worst_chain_class = engine.best_class
        reason_tag = "standard"
        auth_explanation = []
        class_of_hash = {
            str(name).lower(): classification
            for classification, names in engine.rules.get("hashes", {}).items()
            for name in names or []
        }
        chain_hashes: list[str] = []
        for index, fingerprint in enumerate(finding.certificate_fingerprints):
            cert = certs_map.get(fingerprint)
            if not cert:
                continue

            signature_class = engine.certificate_signature_class(cert)
            if weakest_signature is None or engine.severity(signature_class) > engine.severity(weakest_signature_class):
                weakest_signature = cert
                weakest_signature_class = signature_class
            if cert.sig_hash:
                chain_hashes.append(cert.sig_hash.lower())

            # Count every supplied post-leaf certificate, including a root, as chain evidence.
            if (
                index > 0
                and len(finding.certificate_fingerprints) > 1
                and engine.severity(signature_class) > engine.severity(worst_chain_class)
            ):
                worst_chain_class = signature_class
                reason_tag = f"{cert.sig_algo} intermediate: {cert.subject_cn or 'Unknown'}"
        if weakest_signature is not None:
            signature_points = auth_weights["signature_algorithm"][weakest_signature_class]
            if engine.is_not_accepted(weakest_signature_class) and not any(
                item.startswith("signature_not_approved") for item in finding.rule_findings
            ):
                # SHA-1, MD5, DSA and the like, anywhere in the chain. Scored already; named
                # here so the finding, and the band, can see it.
                finding.rule_findings.append(engine.cite("signature_not_approved"))
            auth_score += signature_points
            auth_explanation.append(
                f"weakest signature in chain: {weakest_signature.sig_algo} on "
                f"{weakest_signature.subject_cn or 'Unknown'} -> "
                f"{weakest_signature_class} (+{signature_points})"
            )
        # The type of the leaf key, at the target's level. It is scored on the same scale as
        # the signatures: the weaker of the two is what counts, so a key worse than every
        # signature adds the difference and a key no worse adds nothing.
        first = certs_map.get(finding.certificate_fingerprints[0]) if finding.certificate_fingerprints else None
        key_not_judged: str | None = None
        if engine.check_on("certificate.key_type") and first is not None and first.pub_key_algo:
            key_class = engine.classify_public_key(first.pub_key_algo)
            if engine.is_not_accepted(key_class):
                finding.rule_findings.append(f"{engine.cite('certificate_key_not_accepted')}: {first.pub_key_algo}")
            charged = auth_weights["signature_algorithm"][weakest_signature_class] if weakest_signature is not None else 0
            extra = auth_weights["signature_algorithm"][key_class] - charged
            if key_class == engine.unknown_class:
                # Unknown is neither good nor bad. The profile has no position on this key: a
                # family read without its parameter set (ML-DSA, where -44, -65 and -87 are
                # three different answers), or a type it does not list. It used to be charged
                # the weight of the unknown class where that was more than the signatures
                # cost, and said nothing otherwise. Now the row says the key type was not
                # judged, and there is no authentication score: a number without the key in
                # it, a 0 most of all, would read as "meets the profile". The band is kept,
                # as for a certificate that was not read.
                why = (
                    self.KEY_PARAMETER_SET_NOT_READ if engine.key_family_members(first.pub_key_algo)
                    else self.KEY_TYPE_NOT_LISTED
                )
                note = (
                    f"{engine.cite('leaf_key_type')} (not observed: {first.pub_key_algo} key of "
                    f"{first.subject_cn or 'Unknown'}, {why})"
                )
                if note not in finding.rule_findings:
                    finding.rule_findings.append(note)
                key_not_judged = f"{first.pub_key_algo} key of {first.subject_cn or 'Unknown'}, {why}"
            elif extra > 0:
                auth_score += extra
                auth_explanation.append(f"leaf key {first.pub_key_algo} -> {key_class} (+{extra})")

        # The worst hash anywhere in the chain, counted once. A hash the profile does not
        # list is not charged here; the signature classification already covers it.
        hash_classes = [class_of_hash[name] for name in chain_hashes if name in class_of_hash]
        if hash_classes:
            worst_hash = max(hash_classes, key=engine.severity)
            hash_points = auth_weights["hashes"][worst_hash]
            auth_score += hash_points
            auth_explanation.append(f"worst hash in chain: {worst_hash} (+{hash_points})")
            if engine.is_not_accepted(worst_hash) and not any(
                item.startswith("signature_not_approved") for item in finding.rule_findings
            ):
                # The signature name does not always carry the hash (RSA-PSS). A hash the
                # profile rejects is named the same way, so the finding and the band see it.
                finding.rule_findings.append(engine.cite("signature_not_approved"))

        leaf_cert = certs_map.get(finding.certificate_fingerprints[0])
        outlived = (
            engine.outlived_milestone(leaf_cert.not_after)
            if leaf_cert and engine.check_on("certificate.milestones") else None
        )
        if outlived:
            charge = auth_weights["certificate_outlives"][outlived]
            auth_score += charge["points"]
            auth_explanation.append(f"{charge['label']} (+{charge['points']})")

        if len(finding.certificate_fingerprints) > 1:
            finding.chain_classification = worst_chain_class
            finding.chain_classification_reason = reason_tag

        # Each defect once, in the order it was found. This was list(set(...)), and a set of
        # strings has a different order on every run, so the same scan printed its
        # explanation two ways. The score never moved; the text did.
        val_failures = list(dict.fromkeys(finding.validation_failures))
        # A handshake signature the profile gives points of its own (tls_signature_points) adds
        # those, which may be none.
        scheme = str(finding.observations.get("tls_signature_scheme"))
        scheme_points = (auth_weights.get("tls_signature_points") or {}).get(scheme)
        if scheme_points is not None and "tls_signature_not_accepted" in val_failures:
            val_failures.remove("tls_signature_not_accepted")
            auth_score += scheme_points
            auth_explanation.append(f"tls_signature_not_accepted: {scheme} (+{scheme_points})")
        val_penalty = len(val_failures) * auth_weights["validation_failure_penalty"]
        capped_val = min(auth_weights["validation_failure_cap"], val_penalty)
        if capped_val > 0:
            auth_score += capped_val
            auth_explanation.append(f"validation failures {val_failures} (+{capped_val})")
        self._note_validation_not_observed(finding, engine, auth_explanation)

        leaf_cert = certs_map.get(finding.certificate_fingerprints[0]) if finding.certificate_fingerprints else None
        # Curves are compared under one name each, so a rule that says p-521 matches a
        # certificate recorded as secp521r1, and the other way round.
        same_curve = canonical_group
        key_rules = engine.rules.get("key_sizes", {})
        key_weight = auth_weights.get("key_size", {})
        # Accumulated, then capped once at the end. Assigning here meant that when both the
        # key size and the curve were below preferred, only the second counted - while the
        # explanation printed both, so the breakdown did not add up to the score.
        info_notes = 0
        # The key size rules are keyed by the kind of key, under the name profiles use for it.
        leaf_kind = canonical_key_type(leaf_cert.pub_key_algo) if leaf_cert else None
        if engine.check_on("certificate.key_size") and leaf_cert and leaf_kind in key_rules:
            rules = key_rules[leaf_kind]
            if leaf_cert.pub_key_size is not None and leaf_cert.pub_key_size < engine.minimum_key_bits(leaf_kind, "leaf"):
                points = key_weight.get("below_minimum", 0)
                auth_score += points
                auth_explanation.append(f"{engine.cite('key_size_below_minimum')} (+{points})")
                finding.rule_findings.append(engine.cite("key_size_below_minimum"))
            elif leaf_cert.pub_key_size is not None and leaf_cert.pub_key_size < rules.get("preferred_bits", leaf_cert.pub_key_size):
                points = key_weight.get("below_preferred", 0)
                info_notes += points
                auth_explanation.append(f"key_size_below_preferred (informational) (+{points})")
                finding.rule_findings.append("key_size_below_preferred (informational)")
            preferred_curve = rules.get("preferred_curve")
            if preferred_curve and leaf_cert.pub_key_curve and same_curve(leaf_cert.pub_key_curve) != same_curve(preferred_curve):
                points = key_weight.get("below_preferred", 0)
                info_notes += points
                auth_explanation.append(f"curve_below_preferred (informational) (+{points})")
                finding.rule_findings.append("curve_below_preferred (informational)")
        # Curves the leaf may use at this level. Absent means the level sets no limit.
        allowed_curves = ((engine.rules.get("certificates") or {}).get("leaf") or {}).get("allowed_curves")
        if (
            engine.check_on("certificate.curves")
            and allowed_curves is not None and leaf_cert and leaf_cert.pub_key_curve
            and same_curve(leaf_cert.pub_key_curve) not in {same_curve(curve) for curve in allowed_curves}
        ):
            points = auth_weights["classification_curve_violation"]
            auth_score += points
            auth_explanation.append(f"{engine.cite('classification_curve_violation')} (+{points})")
            finding.rule_findings.append(engine.cite("classification_curve_violation"))
        auth_score += self._judge_by_role(finding, certs_map, engine, auth_weights, auth_explanation)
        auth_score += self._judge_hash_strength(finding, certs_map, engine, auth_weights, auth_explanation)
        auth_score += self._judge_issuer_strength(finding, certs_map, engine, auth_weights, auth_explanation)
        auth_score += self._judge_certificate_form(finding, certs_map, engine, auth_weights, auth_explanation)
        # ISM wording matters here: controls phrased "is used" are mandatory and carry a real
        # penalty, while "preferably" is a preference. The cap keeps preferences from adding
        # up to look like a breach.
        auth_score += min(info_notes, auth_weights.get("informational_note_cap", 0))
        auth_score += self._class_points(finding, certs_map, engine, auth_weights, auth_explanation)

        if key_not_judged:
            # Everything else about the certificate was judged and its findings are listed.
            # The number is withheld, because the key is part of what it would have to say.
            finding.authentication_score = None
            finding.authentication_explanation = f"Not measured (leaf key type: {key_not_judged})."
            return
        finding.authentication_score = min(auth_weights["cap"], scaled(auth_score, auth_multiplier))
        finding.authentication_explanation = "\n    ".join(auth_explanation) + f"\n    subtotal {auth_score} x criticality {criticality} {auth_multiplier} = {finding.authentication_score} (capped at {auth_weights['cap']})"
