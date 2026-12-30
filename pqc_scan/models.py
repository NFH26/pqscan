from collections.abc import Iterable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

# A classification (how a standard sorts an algorithm) and a readiness state (where a key
# exchange stands on post-quantum) are plain strings here. The names belong to the rule
# profile: the ISM says NOT_APPROVED_AFTER_2030, another standard has no such date and says
# something else. The engine works from each name's position and role in the profile
# (RuleEngine.severity, is_not_accepted, readiness_of), never from its spelling, so no
# standard's vocabulary is written in this package.


class Target(BaseModel):
    hostname: str
    port: int = 443
    protocol: str | None = None
    data_lifetime_years: int = 0
    owner: str = "Unknown"
    system_name: str = "Unknown"
    criticality: Literal["low", "medium", "high"] = "medium"
    # The assurance level this target is judged at. The valid names are the profile's
    # (`profile.levels`), so they are checked by the engine, not here. None means the target
    # named no level; the engine fills in the profile's default before anything is scored.
    classification: str | None = None

class CertificateData(BaseModel):
    fingerprint_sha256: str
    subject_cn: str | None = None
    sans: list[str] = Field(default_factory=list)
    issuer: str = ""
    # The whole subject name, to find which certificate issued which. Kept out of every output:
    # the inventory shows the common name.
    subject: str | None = Field(default=None, exclude=True)
    not_before: Any = None
    not_after: Any = None
    pub_key_algo: str = ""
    pub_key_size: int | None = None
    pub_key_curve: str | None = None
    # The RSA public exponent. Read for the profiles that set a minimum for it, and kept out
    # of every output: the inventory has no column for it.
    pub_key_exponent: int | None = Field(default=None, exclude=True)
    sig_algo: str = ""
    sig_hash: str | None = None
    is_self_signed: bool = False
    is_ca: bool = False
    # What the certificate's own bytes show of RFC 5280, and whether it names a CRL or an OCSP
    # responder (rfc5280.py). None means the bytes were not read, as for data from an export:
    # not observed, never a pass. Kept out of every output.
    rfc5280_problems: list[str] | None = Field(default=None, exclude=True)
    revocation_address: bool | None = Field(default=None, exclude=True)
    # The CA says it publishes nothing about revocation of this one (RFC 9608).
    no_revocation_available: bool = Field(default=False, exclude=True)
    # The key identifiers in hex, to find which key signed it: "" where the certificate has none,
    # None where the bytes were not read.
    signer_key_id: str | None = Field(default=None, exclude=True)
    own_key_id: str | None = Field(default=None, exclude=True)
    # The certificate itself, and what checking its signature with another one's key said, by the
    # fingerprint of that one (Scorer._signer).
    der: bytes | None = Field(default=None, exclude=True, repr=False)
    signature_checks: dict[str, bool | None] = Field(default_factory=dict, exclude=True, repr=False)
    # Set by the parser from the profile's base tables. None means nobody classified it,
    # which the scorer treats as the profile's "unknown" classification, never as a pass.
    pub_key_classification: str | None = None
    sig_classification: str | None = None
    usages: list[str] = Field(default_factory=list)


# A finding names what raised it. A server chooses what is in its certificates and how many it
# sends, so the list is cut to a length a person can read.
MOST_LISTED = 10
_LONGEST_NAME = 80


def listed(items: Iterable[str], between: str = "; ") -> str:
    """The items of one finding, each once, with the count of those left out."""
    each = list(dict.fromkeys(items))
    rest = len(each) - MOST_LISTED
    return between.join([*each[:MOST_LISTED], *([f"and {rest} more"] if rest > 0 else [])])


def shown_name(certificate: CertificateData) -> str:
    """A certificate's common name for a finding. X.520 allows 64 characters, and a server can
    send any number."""
    name = certificate.subject_cn or "Unknown"
    return name if len(name) <= _LONGEST_NAME else name[:_LONGEST_NAME] + "..."


class HostFinding(BaseModel):
    # Reject unknown constructor arguments. A mistyped or undeclared field used to be
    # accepted and thrown away, which loses evidence without failing anything.
    model_config = ConfigDict(extra="forbid")

    """One result, whatever protocol produced it.

    Probes differ; this shape does not. Scoring, reporting and the CBOM all work on this and
    never learn which protocol was involved, so adding a protocol costs one probe plus one
    rules section, not a second copy of everything downstream.
    """

    target: Target
    service: Literal["tls", "ssh", "ipsec", "domain"] = "tls"
    # Protocol-neutral version for display ("TLSv1.3", "SSH-2.0"). tls_version stays as the
    # TLS-specific field because `pqc verify` compares it against openssl directly.
    version: str | None = None
    # role -> [{name, classification, in_use}]. Roles are shared across protocols:
    # key_exchange, signature, cipher, mac.
    algorithms: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    # "unknown" means we tried and could not measure. "not_applicable" means there is no
    # key exchange to judge at all: a domain row (SPF, DMARC, MTA-STS, HSTS). Keeping the two
    # apart is what stops a clean DNS check from being counted as a failed scan.
    # One of the profile's readiness states, or one of the two the engine sets itself.
    pq_readiness: str = "unknown"
    observations: dict[str, Any] = Field(default_factory=dict)
    rule_findings: list[str] = Field(default_factory=list)
    not_testable_reason: str | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    negotiated_group: str = "unknown"
    pq_groups_offered: list[str] = Field(default_factory=list)
    # Post-quantum groups the endpoint accepted during the capability probe. This was being
    # passed to the constructor without being declared, so pydantic dropped it silently and
    # the capability evidence never reached the report or the JSON export.
    pq_groups_supported: list[str] = Field(default_factory=list)
    groups_supported: list[str] = Field(default_factory=list)
    best_supported_group: str | None = None
    # True only when the endpoint would accept a group that is STRONGER under the rule
    # profile than the one it negotiates with a default client, not merely different.
    capability_exceeds_default: bool = False
    probe_method: str = "native"
    pq_status: Literal["supported", "not_supported", "not_determinable"] = "not_determinable"
    certificate_fingerprints: list[str] = Field(default_factory=list)
    validation_failures: list[str] = Field(default_factory=list)
    handshake_errors: list[str] = Field(default_factory=list)
    # Suites the server will ACCEPT, which is not the same as the one it prefers. A server
    # that leads with AES-GCM and still accepts 3DES is an ISM-0471 finding; reading only the
    # preferred suite misses exactly the suite an attacker would downgrade to.
    accepted_cipher_suites: list[str] = Field(default_factory=list)
    obsolete_tls_only: bool = False
    max_supported_tls: str | None = None
    confidentiality_score: int | None = None
    authentication_score: int | None = None
    chain_classification: str | None = None
    chain_classification_reason: str = "standard"
    # PQScan's own readiness band, 0-5. Not the PKI Consortium's PQCMM: that model rates a
    # named product on evidence a handshake cannot see. This one describes what the endpoint
    # actually does, and separates "cannot do post-quantum" from "can but does not".
    readiness_band: int | None = None
    readiness_band_name: str | None = None
    confidentiality_explanation: str = ""
    authentication_explanation: str = ""

    @property
    def obsolete_tls(self) -> str | None:
        """The finding of a server that speaks nothing newer than TLS 1.1. `obsolete_tls_only` is also
        set for a TLS 1.2 server that takes only RC4, 3DES or NULL. There the cipher is the finding, and
        the advice to turn off TLS 1.0 and 1.1 would be wrong."""
        if self.obsolete_tls_only and self.max_supported_tls in ("SSLv3", "TLSv1", "TLSv1.1"):
            return f"obsolete_tls ({self.max_supported_tls})"
        return None
