"""The offline golden file: what the scanner concludes about a fixed set of observations.

Why it exists. Making the engine profile-neutral must not move a single ISM result, and live
hosts cannot prove that because they change between runs. So the network is taken out: every
probe is handed a canned observation, and everything after the wire runs for real. That is
the code the profile work touches - the probe layer that turns an observation into a
HostFinding, the scorer, the readiness band, remediation, and every output format.

    python tools/golden.py            compare with the stored file, exit 1 on any difference
    python tools/golden.py --write    rewrite the stored file (only when a change is agreed)

tests/test_golden.py runs the comparison in the normal test run, so `./pqc test` fails the
moment a result moves.

What is NOT covered: the wire parsers and the live handshakes. The unit tests and
`pqc selftest` cover those. Nothing here opens a socket.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import csv
import dataclasses
import datetime
import difflib
import io
import json
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rich.console import Console  # noqa: E402

from pqc_scan import collectors, domain_probe, probes, reporters, tls_probe  # noqa: E402
from pqc_scan.cbom import build_cbom  # noqa: E402
from pqc_scan.collectors import HostObservation  # noqa: E402
from pqc_scan.domain_probe import DomainObservation  # noqa: E402
from pqc_scan.ech import EchConfig  # noqa: E402
from pqc_scan.exporters import write_markdown, write_sarif  # noqa: E402
from pqc_scan.ike_probe import IKEObservation  # noqa: E402
from pqc_scan.models import CertificateData, HostFinding, Target  # noqa: E402
from pqc_scan.parsers import RuleEngine  # noqa: E402
from pqc_scan.remediation import actions_for, consolidate  # noqa: E402
from pqc_scan.revocation import (  # noqa: E402
    GOOD,
    NOT_OBSERVED,
    REVOKED,
    Result,
    RevocationChecker,
)
from pqc_scan.scoring import Scorer  # noqa: E402
from pqc_scan.ssh_probe import SSHObservation  # noqa: E402
from pqc_scan.verify import independent_scores  # noqa: E402

GOLDEN_DIR = ROOT / "tests" / "golden"
CERTS = GOLDEN_DIR / "certs"
PROFILE = "asd_ism"

# Fixed, so no output carries today's date, this machine's user or the installed version.
METADATA = {
    "scan_time": "2026-12-14T00:00:00+00:00",
    "tool_version": "golden",
    "openssl_version": "golden",
    "operator": "golden",
    "engagement": "golden",
    "authorised": True,
    "scope_file": None,
    "probe_method": "native",
}


def _pems(name: str) -> list[str]:
    """The certificates in one fixture file, leaf first, as the collector hands them over."""
    text = (CERTS / f"{name}.pem").read_text(encoding="ascii")
    end = "-----END CERTIFICATE-----"
    return [block.strip() + "\n" + end for block in text.split(end) if block.strip()]


# --------------------------------------------------------------------------------------
# Samples. Each one is what a low-level probe would have returned for one endpoint.
# --------------------------------------------------------------------------------------

class _Told(RevocationChecker):
    """Gives a sample's answers in place of asking a CA."""

    def __init__(self, answers: list[tuple[int, Result]]) -> None:
        super().__init__()
        self.answers = answers

    async def check(self, chain: list[bytes], scanned_host: str, seconds: float) -> list[tuple[int, Result]]:
        return self.answers


def _tls_samples() -> list[dict[str, Any]]:
    modern_groups = ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"]
    return [
        {"id": "tls13-hybrid-rsa-chain", "target": {},
         "observation": HostObservation(
             pems=_pems("rsa2048-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="X25519MLKEM768",
             supported_groups=list(modern_groups))},
        {"id": "tls13-hybrid-stronger-group-available",
         "target": {"criticality": "high", "data_lifetime_years": 7},
         "observation": HostObservation(
             pems=_pems("ecdsa-p256-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_128_GCM_SHA256", negotiated_group="X25519MLKEM768",
             supported_groups=["X25519MLKEM768", "MLKEM1024", "x25519", "secp256r1"])},
        {"id": "tls13-pure-mlkem1024-mldsa87", "target": {},
         "observation": HostObservation(
             pems=_pems("mldsa87-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="MLKEM1024",
             supported_groups=["MLKEM1024", "SecP384r1MLKEM1024", "secp384r1"])},
        {"id": "tls13-secp384r1mlkem1024-mldsa65", "target": {},
         "observation": HostObservation(
             pems=_pems("mldsa65-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="SecP384r1MLKEM1024",
             supported_groups=["SecP384r1MLKEM1024", "secp384r1"])},
        {"id": "tls13-classical-pq-capable", "target": {},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="x25519",
             supported_groups=["x25519", "secp256r1", "X25519MLKEM768"])},
        {"id": "tls13-classical-chacha20",
         "target": {"criticality": "low", "data_lifetime_years": 15},
         "observation": HostObservation(
             pems=_pems("rsa3072-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_CHACHA20_POLY1305_SHA256", negotiated_group="x25519",
             supported_groups=["x25519", "secp256r1", "secp384r1"])},
        {"id": "tls13-mlkem512", "target": {},
         "observation": HostObservation(
             pems=_pems("rsa2048-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="MLKEM512",
             supported_groups=["MLKEM512", "x25519"])},
        {"id": "tls12-ecdhe-cbc", "target": {"data_lifetime_years": 5},
         "observation": HostObservation(
             pems=_pems("rsa2048-chain"), tls_version="TLSv1.2",
             cipher_suite="ECDHE-RSA-AES128-SHA256", negotiated_group="secp256r1",
             tls_signature_scheme_status="not_observed",
             tls_signature_scheme_reason="the signature probe timed out")},
        {"id": "tls12-static-rsa", "target": {},
         "observation": HostObservation(
             pems=_pems("rsa2048-chain"), tls_version="TLSv1.2",
             cipher_suite="AES256-GCM-SHA384", negotiated_group="rsa_kx",
             tls_signature_scheme_status="not_applicable",
             tls_signature_scheme_reason="the selected suite has no signed ServerKeyExchange")},
        # What the collector returns for RSA key transport on TLS 1.2: no named curve in the
        # handshake, so the group is "unknown". The probe layer names it rsa_kx from the
        # cipher suite, so this sample and the one above must come out the same.
        {"id": "tls12-static-rsa-no-named-curve", "target": {},
         "observation": HostObservation(
             pems=_pems("rsa2048-chain"), tls_version="TLSv1.2",
             cipher_suite="AES256-GCM-SHA384", negotiated_group="unknown",
             tls_signature_scheme_status="not_applicable",
             tls_signature_scheme_reason="the selected suite has no signed ServerKeyExchange")},
        {"id": "tls12-weak-suites-accepted", "target": {}, "deep": True,
         "accepted": [
             "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
             "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA",
         ],
         "tls12_groups": ["secp256r1", "x25519"],
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.2",
             cipher_suite="ECDHE-ECDSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
             tls_signature_scheme="ecdsa_secp384r1_sha384",
             tls_signature_scheme_status="observed")},
        {"id": "tls12-signature-rsa-pkcs1", "target": {},
         "observation": HostObservation(
             pems=_pems("rsa3072-chain"), tls_version="TLSv1.2",
             cipher_suite="ECDHE-RSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
             tls_signature_scheme="rsa_pkcs1_sha256",
             tls_signature_scheme_status="observed")},
        {"id": "tls12-signature-rsa-pss", "target": {},
         "observation": HostObservation(
             pems=_pems("rsa3072-chain"), tls_version="TLSv1.2",
             cipher_suite="ECDHE-RSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
             tls_signature_scheme="rsa_pss_rsae_sha256",
             tls_signature_scheme_status="observed")},
        # --deep with one single-suite offer unanswered (a timeout): named, not called refused.
        {"id": "tls12-deep-one-suite-not-answered", "target": {}, "deep": True,
         "accepted": ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"],
         "refused": ["TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA"],
         "unanswered": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
         "tls12_groups_unclear": ["x25519"],
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.2",
             cipher_suite="ECDHE-ECDSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
             tls_signature_scheme="ecdsa_secp384r1_sha384",
             tls_signature_scheme_status="observed")},
        # --deep with no single-suite offer answered: the whole check is not observed.
        {"id": "tls12-deep-no-suite-answered", "target": {}, "deep": True,
         "tls12_groups_unclear": ["secp256r1", "x25519"],
         "unanswered": [
             "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_CBC_SHA",
             "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA",
         ],
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.2",
             cipher_suite="ECDHE-ECDSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
             tls_signature_scheme="ecdsa_secp384r1_sha384",
             tls_signature_scheme_status="observed")},
        {"id": "tls10-only-3des", "target": {},
         "observation": HostObservation(
             cipher_suite="TLS_RSA_WITH_3DES_EDE_CBC_SHA", obsolete_tls_only=True,
             max_supported_tls="TLSv1", validation_failures=["obsolete_cipher"])},
        {"id": "tls12-null-cipher", "target": {},
         "observation": HostObservation(
             cipher_suite="TLS_RSA_WITH_NULL_SHA256", obsolete_tls_only=True,
             max_supported_tls="TLSv1.2", validation_failures=["null_or_export_cipher"],
             tls_signature_scheme_status="not_applicable",
             tls_signature_scheme_reason="the selected suite has no signed ServerKeyExchange")},
        {"id": "tls12-rc4", "target": {},
         "observation": HostObservation(
             cipher_suite="TLS_RSA_WITH_RC4_128_SHA", obsolete_tls_only=True,
             max_supported_tls="TLSv1.2", validation_failures=["broken_stream_cipher"],
             tls_signature_scheme_status="not_applicable",
             tls_signature_scheme_reason="the selected suite has no signed ServerKeyExchange")},
        {"id": "starttls-refused", "target": {"port": 21, "protocol": "starttls:ftp"},
         "observation": HostObservation(
             validation_failures=["no_tls_offered"],
             errors=["the server does not offer AUTH TLS"])},
        {"id": "tls13-expired-wrong-host", "target": {},
         "observation": HostObservation(
             pems=_pems("rsa2048-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="x25519",
             supported_groups=["x25519", "secp256r1"],
             validation_failures=["expired", "hostname_mismatch"])},
        # --revocation: the CA says the leaf was revoked, and one that gave no usable answer.
        {"id": "tls13-certificate-revoked", "target": {},
         "revocation": [(0, Result(REVOKED, "OCSP", "2026-12-01")), (1, Result(GOOD, "CRL"))],
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        {"id": "tls13-revocation-not-observed", "target": {},
         "revocation": [(0, Result(NOT_OBSERVED, reason="CRL: no answer in time")), (1, Result(GOOD, "CRL"))],
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        # The handshake was measured and no certificate was read. The band stays; the row
        # says the certificate was not observed.
        {"id": "tls13-certificate-not-read", "target": {},
         "observation": HostObservation(
             tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
             negotiated_group="secp384r1", supported_groups=["x25519", "secp256r1", "secp384r1"],
             errors=["the certificate chain could not be read"])},
        # The certificate was read and the connection that validates it was reset. The band
        # and the certificate findings stay; the row says validation was not observed.
        {"id": "tls13-validation-not-observed", "target": {},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["x25519", "secp256r1", "secp384r1"],
             errors=["strict_verify_error:connection lost"], validation_not_observed="failed")},
        # The handshake answered and the probe that reads the key exchange timed out, as on
        # self-signed.badssl.com in CI on 0.7.1. No score and no band; the row says why, and
        # what the handshake showed (version, cipher, certificate) is judged as always.
        {"id": "tls12-key-exchange-not-observed", "target": {},
         "observation": HostObservation(
             pems=_pems("rsa2048-chain"), tls_version="TLSv1.2",
             cipher_suite="ECDHE-RSA-AES256-GCM-SHA384", negotiated_group="unknown",
             errors=["native_group_probe:timeout"], key_exchange_not_observed="timed_out",
             tls_signature_scheme="rsa_pss_rsae_sha256",
             tls_signature_scheme_status="observed")},
        # The group in use is classical, and the probe for the post-quantum group got no
        # answer: band 2 stays, the row names the probe, and the simple view says post-quantum
        # support could not be checked.
        {"id": "tls13-post-quantum-probe-not-answered", "target": {},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["x25519", "secp256r1", "secp384r1"],
             groups_not_observed=["X25519MLKEM768"])},
        # The same unanswered probe on a band 1 row (ChaCha20): the row keeps its band 1 result
        # and step, and lists the probe only as not observed.
        {"id": "tls13-band-1-post-quantum-probe-not-answered",
         "target": {"criticality": "low", "data_lifetime_years": 15},
         "observation": HostObservation(
             pems=_pems("rsa3072-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_CHACHA20_POLY1305_SHA256", negotiated_group="x25519",
             supported_groups=["x25519", "secp256r1", "secp384r1"],
             groups_not_observed=["X25519MLKEM768"])},
        # The server closed the connection during the handshake, and again when asked once more.
        {"id": "tls-closed-during-handshake", "target": {},
         "observation": HostObservation(
             errors=["closed_during_handshake: the server closed the connection during the handshake"])},
        {"id": "tls13-self-signed-ed25519", "target": {},
         "observation": HostObservation(
             pems=_pems("ed25519-selfsigned"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="x25519",
             supported_groups=["x25519"], validation_failures=["self_signed"])},
        {"id": "tls13-secret-p384", "target": {"classification": "S"},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1", "x25519"])},
        {"id": "tls13-top-secret-p256", "target": {"classification": "TS"},
         "observation": HostObservation(
             pems=_pems("ecdsa-p256-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        # The key exchange itself at the two higher levels. The certificates are fine at
        # both, so whatever these report comes from the group alone.
        {"id": "tls13-secret-x25519", "target": {"classification": "S"},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="x25519",
             supported_groups=["x25519", "secp384r1"])},
        {"id": "tls13-secret-ffdhe2048", "target": {"classification": "S"},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="ffdhe2048",
             supported_groups=["ffdhe2048"])},
        {"id": "tls13-secret-hybrid", "target": {"classification": "S"},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="X25519MLKEM768",
             supported_groups=["X25519MLKEM768", "secp384r1"])},
        # The same P-384 key and group at both levels, the leaf signed with SHA-256. S allows
        # SHA-256 (ISM-1767) and TS does not (ISM-1768).
        {"id": "tls13-secret-sha256", "target": {"classification": "S"},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-sha256-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        {"id": "tls13-top-secret-sha256", "target": {"classification": "TS"},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-sha256-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        {"id": "tls13-top-secret-p256-group", "target": {"classification": "TS"},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp256r1",
             supported_groups=["secp256r1", "secp384r1"])},
        {"id": "tls-connection-reset", "target": {},
         "observation": HostObservation(errors=["ConnectionResetError: TLS connection failed"])},
        {"id": "tls-dns-failure", "target": {},
         "observation": HostObservation(
             errors=["gaierror: [Errno -2] Name or service not known"])},
        {"id": "tls-connect-timeout", "target": {},
         "observation": HostObservation(errors=["timed out after 10.0s during TCP connect"])},
        # Cases the NCS-2 profile asked for (R16) that no sample above covers. They run under
        # every profile.
        # P-384 on TLS 1.2 with an AES-GCM suite, nothing else of note.
        {"id": "tls12-p384-gcm", "target": {},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.2",
             cipher_suite="ECDHE-ECDSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
             tls_signature_scheme="ecdsa_secp384r1_sha384",
             tls_signature_scheme_status="observed")},
        # P-384 negotiated by default, a hybrid with P-384 also accepted.
        {"id": "tls13-p384-pq-capable", "target": {},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1", "SecP384r1MLKEM1024"])},
        # 0.9.0, R14. `versions` is what the server does with each TLS version older than the one
        # it negotiates: True accepted, None no answer, left out refused. The run hands over only
        # the versions the profile asks about.
        {"id": "tls13-accepts-tls12-and-tls10", "target": {},
         "versions": {"TLSv1.2": True, "TLSv1": True},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        {"id": "tls13-old-version-probe-not-answered", "target": {},
         "versions": {"TLSv1.1": None},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        # --deep on a server that negotiates TLS 1.3: its TLS 1.2 suites, weak and sound.
        {"id": "tls13-deep-weak-tls12-suites", "target": {}, "deep": True,
         "versions": {"TLSv1.2": True},
         "accepted": ["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_CBC_SHA",
                      "TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        {"id": "tls13-deep-sound-tls12-suites", "target": {}, "deep": True,
         "versions": {"TLSv1.2": True},
         "accepted": ["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"],
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        # --deep on an ECDSA-only server, which takes none of the RSA suites: its CBC suites are
        # found, and each listed CBC suite is asked about encrypt-then-MAC (NCS-2 basic).
        {"id": "tls12-deep-ecdsa-only-cbc", "target": {}, "deep": True,
         "accepted": [
             "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
             "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
         ],
         "accepted_etm": {
             "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256": False, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384": True,
         },
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.2",
             cipher_suite="ECDHE-ECDSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
             tls_signature_scheme="ecdsa_secp384r1_sha384",
             tls_signature_scheme_status="observed")},
        # --deep on a TLS 1.3 server with a common modern TLS 1.2 list: AES-GCM and ChaCha20,
        # with ECDHE and DHE. The ISM does not approve ChaCha20; NCS-2 lists no DHE suite.
        {"id": "tls13-deep-chacha20-and-dhe", "target": {}, "deep": True,
         "versions": {"TLSv1.2": True},
         "accepted": [
             "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
             "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
         ],
         "accepted_dhe": "dhe-2048",
         "observation": HostObservation(
             pems=_pems("rsa3072-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        # --deep at SECRET on a TLS 1.3 server that still accepts TLS 1.2 DHE with a 2048-bit
        # modulus. ISM-1759 asks for 3072, so its DHE suite is one the ISM does not allow, and
        # the server leaves band 2, where its TLS 1.3 key exchange would put it.
        {"id": "tls13-deep-dhe-2048-at-secret", "target": {"classification": "S"}, "deep": True,
         "versions": {"TLSv1.2": True},
         "accepted": ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"],
         "accepted_dhe": "dhe-2048",
         "observation": HostObservation(
             pems=_pems("rsa3072-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="secp384r1",
             supported_groups=["secp384r1"])},
        # --deep where one encrypt-then-MAC question got no answer: named as not observed, no points.
        {"id": "tls12-deep-cbc-etm-not-answered", "target": {}, "deep": True,
         "accepted": [
             "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
             "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
         ],
         "accepted_etm": {
             "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256": None, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384": True,
         },
         "observation": HostObservation(
             pems=_pems("rsa3072-chain"), tls_version="TLSv1.2",
             cipher_suite="ECDHE-RSA-AES256-GCM-SHA384", negotiated_group="secp384r1",
             tls_signature_scheme="rsa_pss_rsae_sha384",
             tls_signature_scheme_status="observed")},
        # A prime the server made itself, big enough and not a safe prime.
        {"id": "tls12-dhe-prime-not-safe", "target": {},
         "observation": HostObservation(
             pems=_pems("rsa3072-chain"), tls_version="TLSv1.2",
             cipher_suite="DHE-RSA-AES256-GCM-SHA384", negotiated_group="dhe-3072",
             tls_signature_scheme="rsa_pss_rsae_sha256",
             tls_signature_scheme_status="observed", dh_prime_status="not_safe")},
        # 0.9.0, R17: what a server accepts beside the group it picks. The best hybrid, with
        # X25519MLKEM768 and X25519 kept for browsers, at the base level and at advanced.
        {"id": "tls13-best-hybrid-weaker-groups-accepted", "target": {},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="SecP384r1MLKEM1024",
             supported_groups=["x25519", "secp384r1", "X25519MLKEM768", "SecP384r1MLKEM1024"])},
        {"id": "tls13-best-hybrid-weaker-groups-accepted-advanced", "target": {"classification": "advanced"},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="SecP384r1MLKEM1024",
             supported_groups=["x25519", "secp384r1", "X25519MLKEM768", "SecP384r1MLKEM1024"])},
        # ML-KEM-512 is approved by neither standard.
        {"id": "tls13-mlkem512-accepted", "target": {},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="SecP384r1MLKEM1024",
             supported_groups=["secp384r1", "MLKEM512", "SecP384r1MLKEM1024"])},
        {"id": "tls13-accepted-group-probes-not-answered", "target": {},
         "observation": HostObservation(
             pems=_pems("ecdsa-p384-chain"), tls_version="TLSv1.3",
             cipher_suite="TLS_AES_256_GCM_SHA384", negotiated_group="SecP384r1MLKEM1024",
             supported_groups=["secp384r1", "SecP384r1MLKEM1024"],
             groups_not_observed=["x25519", "MLKEM512"],
             groups_unanswered=["x25519", "MLKEM512"])},
    ]


def _ssh_samples() -> list[dict[str, Any]]:
    return [
        {"id": "ssh-openssh-hybrid", "target": {},
         "observation": SSHObservation(
             banner="SSH-2.0-OpenSSH_10.0", protocol_version="2.0", software="OpenSSH_10.0",
             kex_algorithms=[
                 "mlkem768x25519-sha256", "sntrup761x25519-sha512",
                 "sntrup761x25519-sha512@openssh.com", "curve25519-sha256",
                 "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
                 "ecdh-sha2-nistp521", "ext-info-s", "kex-strict-s-v00@openssh.com",
             ],
             host_key_algorithms=["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"],
             ciphers=["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com",
                      "aes128-gcm@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr"],
             macs=["umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
                   "hmac-sha2-512-etm@openssh.com", "hmac-sha2-512"])},
        {"id": "ssh-legacy", "target": {"data_lifetime_years": 12},
         "observation": SSHObservation(
             banner="SSH-2.0-OpenSSH_6.6", protocol_version="2.0", software="OpenSSH_6.6",
             kex_algorithms=["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1",
                             "ecdh-sha2-nistp256"],
             host_key_algorithms=["ssh-rsa", "ssh-dss"],
             ciphers=["aes128-cbc", "3des-cbc", "aes128-ctr"],
             macs=["hmac-sha1", "hmac-md5"])},
        {"id": "ssh-version-1", "target": {},
         "observation": SSHObservation(
             banner="SSH-1.99-OpenSSH_3.9", protocol_version="1.99", software="OpenSSH_3.9",
             kex_algorithms=["diffie-hellman-group14-sha256"],
             host_key_algorithms=["rsa-sha2-256"],
             ciphers=["aes256-ctr"], macs=["hmac-sha2-256"])},
        {"id": "ssh-approved-only", "target": {"criticality": "high"},
         "observation": SSHObservation(
             banner="SSH-2.0-golden", protocol_version="2.0", software="golden",
             kex_algorithms=["mlkem1024nistp384-sha384"],
             host_key_algorithms=["ssh-mldsa-87"],
             ciphers=["aes256-gcm@openssh.com"], macs=["hmac-sha2-512-etm@openssh.com"])},
        {"id": "ssh-unknown-names", "target": {},
         "observation": SSHObservation(
             banner="SSH-2.0-golden", protocol_version="2.0", software="golden",
             kex_algorithms=["curve25519-sha256", "new-kex@example.org"],
             host_key_algorithms=["ssh-ed25519-cert-v01@openssh.com", "new-key@example.org"],
             ciphers=["aes256-ctr"], macs=["hmac-sha2-512"])},
        {"id": "ssh-no-kexinit", "target": {},
         "observation": SSHObservation(
             banner="SSH-2.0-golden", protocol_version="2.0",
             errors=["timed out after 10.0s during SSH key exchange init"],
             not_testable_reason="timeout")},
        {"id": "ssh-secret-classical", "target": {"classification": "S"},
         "observation": SSHObservation(
             banner="SSH-2.0-golden", protocol_version="2.0", software="golden",
             kex_algorithms=["curve25519-sha256", "ecdh-sha2-nistp384",
                             "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
                             "diffie-hellman-group-exchange-sha256"],
             host_key_algorithms=["rsa-sha2-512"],
             ciphers=["aes256-gcm@openssh.com"], macs=["hmac-sha2-512-etm@openssh.com"])},
        # Group exchange at S, whose modulus the scan does not measure. Offered beside P-384:
        # a "not observed" note, and the band comes from P-384.
        {"id": "ssh-secret-group-exchange", "target": {"classification": "S"},
         "observation": SSHObservation(
             banner="SSH-2.0-golden", protocol_version="2.0", software="golden",
             kex_algorithms=["ecdh-sha2-nistp384", "diffie-hellman-group-exchange-sha256"],
             host_key_algorithms=["rsa-sha2-512"],
             ciphers=["aes256-gcm@openssh.com"], macs=["hmac-sha2-512-etm@openssh.com"])},
        # The only key exchange on offer is the one that cannot be measured: no band.
        {"id": "ssh-secret-group-exchange-only", "target": {"classification": "S"},
         "observation": SSHObservation(
             banner="SSH-2.0-golden", protocol_version="2.0", software="golden",
             kex_algorithms=["diffie-hellman-group-exchange-sha256"],
             host_key_algorithms=["rsa-sha2-512"],
             ciphers=["aes256-gcm@openssh.com"], macs=["hmac-sha2-512-etm@openssh.com"])},
        {"id": "ssh-top-secret-p256", "target": {"classification": "TS"},
         "observation": SSHObservation(
             banner="SSH-2.0-golden", protocol_version="2.0", software="golden",
             kex_algorithms=["ecdh-sha2-nistp256"],
             host_key_algorithms=["rsa-sha2-512"],
             ciphers=["aes256-gcm@openssh.com"], macs=["hmac-sha2-512-etm@openssh.com"])},
        # R16: an SSH server on P-384 with AES-GCM and HMAC-SHA2, nothing post-quantum.
        {"id": "ssh-p384-gcm", "target": {},
         "observation": SSHObservation(
             banner="SSH-2.0-golden", protocol_version="2.0", software="golden",
             kex_algorithms=["ecdh-sha2-nistp384"],
             host_key_algorithms=["ecdsa-sha2-nistp384"],
             ciphers=["aes256-gcm@openssh.com"], macs=["hmac-sha2-512"])},
    ]


def _ipsec_samples() -> list[dict[str, Any]]:
    def ike(**kwargs: Any) -> IKEObservation:
        return IKEObservation(responded=True, version_major=2, **kwargs)

    return [
        {"id": "ike-ecp384-gcm", "target": {},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_384", integrity="NONE", dh_group="ECP_384",
                            signature_hashes=["SHA2-256", "SHA2-384", "SHA2-512", "Identity"])},
        {"id": "ike-modp2048-cbc", "target": {"data_lifetime_years": 6},
         "observation": ike(encryption="ENCR_AES_CBC", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_256", integrity="AUTH_HMAC_SHA2_256_128",
                            dh_group="MODP_2048", notify_errors=["INVALID_KE_PAYLOAD:MODP_2048"])},
        {"id": "ike-modp1024-3des", "target": {},
         "observation": ike(encryption="ENCR_3DES", prf="PRF_HMAC_SHA1",
                            integrity="AUTH_HMAC_SHA1_96", dh_group="MODP_1024",
                            signature_hashes=["SHA1", "SHA2-256"])},
        {"id": "ike-mlkem1024", "target": {},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ML_KEM_1024")},
        {"id": "ike-mlkem768", "target": {},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ML_KEM_768")},
        {"id": "ike-mlkem512", "target": {},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ML_KEM_512")},
        {"id": "ike-cbc-without-integrity", "target": {},
         "observation": ike(encryption="ENCR_AES_CBC", encryption_key_bits=128,
                            prf="PRF_HMAC_SHA2_256", integrity="NONE", dh_group="ECP_256")},
        {"id": "ike-version-1", "target": {},
         "observation": IKEObservation(
             responded=True, version_major=1, encryption="ENCR_AES_CBC", encryption_key_bits=256,
             prf="PRF_HMAC_SHA2_256", integrity="AUTH_HMAC_SHA2_256_128", dh_group="MODP_2048")},
        {"id": "ike-no-response", "target": {},
         "observation": IKEObservation(
             errors=["no IKE response from ike-no-response.golden.example:500 after 10.0s "
                     "(no responder, or UDP filtered in between)"],
             not_testable_reason="no_ike_response")},
        {"id": "ike-secret-modp2048", "target": {"classification": "S"},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="MODP_2048")},
        {"id": "ike-secret-curve25519", "target": {"classification": "S"},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="CURVE25519",
                            signature_hashes=["SHA2-256", "SHA2-384", "SHA2-512", "Identity"])},
        {"id": "ike-top-secret-ecp256", "target": {"classification": "TS"},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_256")},
        # A group number the probe has no name for, so no profile lists it. Its strength is
        # not known, and unknown must read as neither good nor bad.
        {"id": "ike-unlisted-group", "target": {},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="GROUP_1040")},
        # Gateways that refuse the first offer and answer the wider one, and one that refuses both.
        {"id": "ike-wider-camellia-ccm", "target": {},
         "observation": ike(encryption="ENCR_CAMELLIA_CCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_384",
                            notify_errors=["NO_PROPOSAL_CHOSEN", "WIDER_OFFER_SENT"],
                            signature_hashes=["SHA2-512"])},
        {"id": "ike-wider-aes-ctr-cmac", "target": {},
         "observation": ike(encryption="ENCR_AES_CTR", encryption_key_bits=256,
                            prf="PRF_AES128_CMAC", integrity="AUTH_AES_CMAC_96", dh_group="ECP_521",
                            notify_errors=["NO_PROPOSAL_CHOSEN", "WIDER_OFFER_SENT"],
                            signature_hashes=["SHA2-512"])},
        {"id": "ike-wider-chacha20-brainpool", "target": {},
         "observation": ike(encryption="ENCR_CHACHA20_POLY1305",
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="brainpoolP384r1",
                            notify_errors=["NO_PROPOSAL_CHOSEN", "WIDER_OFFER_SENT"],
                            signature_hashes=["SHA2-512"])},
        {"id": "ike-refused-both-offers", "target": {},
         "observation": ike(notify_errors=["NO_PROPOSAL_CHOSEN", "WIDER_OFFER_SENT", "NO_PROPOSAL_CHOSEN"])},
        # ML-KEM as an additional key exchange beside a classical group (RFC 9370).
        {"id": "ike-hybrid-p384-mlkem768", "target": {},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_384",
                            notify_errors=["HYBRID_OFFER_SENT"], signature_hashes=["SHA2-512"],
                            additional_key_exchange=[(1, "ML_KEM_768")], intermediate_exchange=True,
                            hybrid_offer="chosen")},
        {"id": "ike-hybrid-p521-mlkem1024", "target": {},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_521",
                            notify_errors=["HYBRID_OFFER_SENT"], signature_hashes=["SHA2-512"],
                            additional_key_exchange=[(1, "ML_KEM_1024")], intermediate_exchange=True,
                            hybrid_offer="chosen")},
        {"id": "ike-hybrid-modp2048-mlkem768", "target": {},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="MODP_2048",
                            notify_errors=["HYBRID_OFFER_SENT"], signature_hashes=["SHA2-512"],
                            additional_key_exchange=[(1, "ML_KEM_768")], intermediate_exchange=True,
                            hybrid_offer="chosen")},
        # One that answered before, and gave the offer of a hybrid no clear answer.
        {"id": "ike-hybrid-no-clear-answer", "target": {},
         "observation": ike(encryption="ENCR_AES_GCM_16", encryption_key_bits=256,
                            prf="PRF_HMAC_SHA2_512", integrity="NONE", dh_group="ECP_384",
                            notify_errors=["HYBRID_OFFER_SENT"], signature_hashes=["SHA2-512"],
                            hybrid_offer="no_clear_answer")},
    ]


def _domain_samples() -> list[dict[str, Any]]:
    """What each sample domain would answer, for every domain check.

    `observation` is what a probe asking for everything would see. `errors` are the lookups
    that failed, each with the check it belongs to. `_as_probed` gives the probe only what the
    profile asks for, so a check the profile does not have was never looked up.
    """
    everything = {"spf", "dmarc", "mta_sts", "hsts", "dnssec"}

    def zone(name: str) -> str:
        return f"{name}.golden.example"

    unread_dns = "no system resolver found; use --resolver"
    no_ech = "no ECH config published"
    # 0.8.0, R18: ECH configs. The accepted hybrid with HKDF-SHA384 and AES-256-GCM; X25519, as
    # sites publish today, with AES-128-GCM and ChaCha20Poly1305; the hybrid with suites that are
    # basic only, on the advanced sample.
    hybrid = EchConfig(config_id=1, kem=0x0051, suites=((0x0002, 0x0002),), public_name="public.golden.example")
    x25519 = EchConfig(config_id=2, kem=0x0020, suites=((0x0001, 0x0001), (0x0001, 0x0003)),
                       public_name="public.golden.example")
    basic_suites = EchConfig(config_id=3, kem=0x0051, suites=((0x0001, 0x0001), (0x0003, 0x0002)),
                             public_name="public.golden.example")
    p384_sha384 = EchConfig(config_id=4, kem=0x0011, suites=((0x0002, 0x0002),),
                            public_name="public.golden.example")
    return [
        {"id": "domain-all-controls-met", "target": {},
         "observation": DomainObservation(
             spf="v=spf1 include:_spf.golden.example -all", spf_hard_fail=True,
             dmarc="v=DMARC1; p=reject; rua=mailto:dmarc@golden.example", dmarc_policy="reject",
             dkim_selector="selector1", mta_sts_dns=True, mta_sts_policy_mode="enforce",
             hsts="max-age=31536000; includeSubDomains", hsts_max_age=31536000,
             dnssec="signed", dnssec_zone=zone("domain-all-controls-met"),
             dnssec_algorithms=[14], dnssec_ds_digests=[4],
             ech_configs=[hybrid], observed=everything | {"ech"})},
        {"id": "domain-ech-p384-sha384-advanced", "target": {"classification": "advanced"},
         "observation": DomainObservation(
             spf="v=spf1 include:_spf.golden.example -all", spf_hard_fail=True,
             dmarc="v=DMARC1; p=reject; rua=mailto:dmarc@golden.example", dmarc_policy="reject",
             dkim_selector="selector1", mta_sts_dns=True, mta_sts_policy_mode="enforce",
             hsts="max-age=31536000; includeSubDomains", hsts_max_age=31536000,
             dnssec="signed", dnssec_zone=zone("domain-ech-p384-sha384-advanced"),
             dnssec_algorithms=[14], dnssec_ds_digests=[4],
             ech_configs=[p384_sha384], observed=everything | {"ech"})},
        {"id": "domain-nothing-published", "target": {},
         "observation": DomainObservation(
             dnssec="unsigned", dnssec_zone=zone("domain-nothing-published"), ech_not_observed=no_ech,
             observed=set(everything))},
        {"id": "domain-soft-settings", "target": {"criticality": "high"},
         "observation": DomainObservation(
             spf="v=spf1 include:_spf.golden.example ~all", spf_hard_fail=False,
             dmarc="v=DMARC1; p=quarantine", dmarc_policy="quarantine",
             mta_sts_dns=True, mta_sts_policy_mode="testing",
             hsts="max-age=300", hsts_max_age=300,
             dnssec="signed", dnssec_zone=zone("domain-soft-settings"),
             dnssec_algorithms=[8], dnssec_ds_digests=[1, 2], dnssec_nsec3_hashes=[1],
             ech_configs=[x25519], observed=everything | {"ech"})},
        {"id": "domain-partly-observed", "target": {},
         "observation": DomainObservation(
             spf="v=spf1 -all", spf_hard_fail=True,
             dnssec_not_observed="resolver doesn't return DNSSEC records",
             ech_not_observed="no HTTPS record returned, and none for cloudflare.com either",
             observed={"spf", "dmarc"}),
         "errors": [("mta_sts", "DNS _mta-sts.domain-partly-observed.golden.example: TimeoutError: "),
                    ("hsts", "could not fetch https://domain-partly-observed.golden.example/ to read security headers")]},
        {"id": "domain-lookups-failed", "target": {},
         "observation": DomainObservation(
             dnssec_not_observed="DNS lookup failed", ech_not_observed="DNS lookup failed",
             not_testable_reason="dns_failure"),
         "errors": [("spf", "DNS domain-lookups-failed.golden.example: TimeoutError: "),
                    ("hsts", "could not fetch https://domain-lookups-failed.golden.example/ to read security headers")]},
        # 0.8.0: a zone that signs, and whose parent answered that it has no DS record.
        {"id": "domain-keys-without-ds", "target": {},
         "observation": DomainObservation(
             spf="v=spf1 -all", spf_hard_fail=True, dmarc="v=DMARC1; p=reject", dmarc_policy="reject",
             dkim_selector="selector1",
             mta_sts_dns=True, mta_sts_policy_mode="enforce", hsts="max-age=31536000", hsts_max_age=31536000,
             dnssec="not_linked", dnssec_zone=zone("domain-keys-without-ds"), dnssec_algorithms=[13],
             ech_not_observed=no_ech, observed=set(everything))},
        # 0.8.0: Ed448 with a SHA-256 DS record, at the base level and at NCS-2's advanced level,
        # which accepts only SHA-384 there.
        {"id": "domain-ed448-ds-sha256", "target": {},
         "observation": DomainObservation(
             spf="v=spf1 -all", spf_hard_fail=True, dmarc="v=DMARC1; p=reject", dmarc_policy="reject",
             dkim_selector="selector1",
             mta_sts_dns=True, mta_sts_policy_mode="enforce", hsts="max-age=31536000", hsts_max_age=31536000,
             dnssec="signed", dnssec_zone=zone("domain-ed448-ds-sha256"),
             dnssec_algorithms=[16], dnssec_ds_digests=[2],
             ech_versions_skipped=[0xFE0A], ech_not_observed="ECH config version 0xFE0A is not one PQScan reads",
             observed=set(everything))},
        {"id": "domain-ed448-ds-sha256-advanced", "target": {"classification": "advanced"},
         "observation": DomainObservation(
             spf="v=spf1 -all", spf_hard_fail=True, dmarc="v=DMARC1; p=reject", dmarc_policy="reject",
             dkim_selector="selector1",
             mta_sts_dns=True, mta_sts_policy_mode="enforce", hsts="max-age=31536000", hsts_max_age=31536000,
             dnssec="signed", dnssec_zone=zone("domain-ed448-ds-sha256-advanced"),
             dnssec_algorithms=[16], dnssec_ds_digests=[2],
             ech_configs=[basic_suites], observed=everything | {"ech"})},
        # 0.8.0: no resolver named and none found. The site itself still answers.
        {"id": "domain-no-system-resolver", "target": {},
         "observation": DomainObservation(
             hsts="max-age=31536000", hsts_max_age=31536000,
             dns_not_observed=unread_dns, dnssec_not_observed=unread_dns, ech_not_observed=unread_dns,
             not_testable_reason="no_resolver", observed={"hsts"}),
         "errors": [("dns", unread_dns)]},
        # 0.8.0: every control met but one, whose lookup failed. A row with a check not observed
        # never reads "ok". NCS-2 does not ask for MTA-STS, so there the row is all observed.
        {"id": "domain-mta-sts-not-observed", "target": {},
         "observation": DomainObservation(
             spf="v=spf1 -all", spf_hard_fail=True, dmarc="v=DMARC1; p=reject", dmarc_policy="reject",
             dkim_selector="selector1", hsts="max-age=31536000", hsts_max_age=31536000,
             dnssec="signed", dnssec_zone=zone("domain-mta-sts-not-observed"),
             dnssec_algorithms=[14], dnssec_ds_digests=[4],
             ech_configs=[hybrid], observed=(everything - {"mta_sts"}) | {"ech"}),
         "errors": [("mta_sts", "DNS _mta-sts.domain-mta-sts-not-observed.golden.example: TimeoutError: ")]},
    ]


# The observation fields each domain check fills.
_DOMAIN_FIELDS: dict[str, tuple[str, ...]] = {
    "spf": ("spf", "spf_hard_fail"),
    "dmarc": ("dmarc", "dmarc_policy"),
    "dkim": ("dkim_selector",),
    "mta_sts": ("mta_sts_dns", "mta_sts_policy_mode"),
    "hsts": ("hsts", "hsts_max_age"),
    "dnssec": ("dnssec", "dnssec_zone", "dnssec_algorithms", "dnssec_ds_digests", "dnssec_nsec3_hashes",
               "dnssec_not_observed"),
    "ech": ("ech_configs", "ech_versions_skipped", "ech_not_observed"),
}


def _as_probed(sample: dict[str, Any], wanted: set[str]) -> DomainObservation:
    """The sample's observation as a probe asking only for `wanted` would make it, the way
    `domain_probe.probe_domain` does: a check that is not wanted leaves its fields empty, is
    not observed and has no failed lookup, and whether the domain was read at all follows the
    same rule. Under a profile that asks for everything this is the observation as written."""
    canned: DomainObservation = sample["observation"]
    dns_wanted = bool(wanted & domain_probe.DNS_CHECKS)
    seen = DomainObservation(
        domain=canned.domain,
        **{name: getattr(canned, name) for label in sorted(wanted) for name in _DOMAIN_FIELDS.get(label, ())},
    )
    seen.observed = set(canned.observed) & wanted
    seen.dns_not_observed = canned.dns_not_observed if dns_wanted else None
    seen.errors = [text for label, text in sample.get("errors", [])
                   if label in wanted or (label == "dns" and dns_wanted)]
    if wanted & {"spf", "dmarc"}:
        seen.not_testable_reason = canned.not_testable_reason
    elif seen.errors and not seen.observed:
        seen.not_testable_reason = "no_resolver" if seen.dns_not_observed else "site_unreachable"
    return seen


def _direct_samples(engine: RuleEngine) -> list[dict[str, Any]]:
    """Scored without a probe: certificates this library cannot create or parse.

    The cryptography library refuses to sign with SHA-1 and has no SLH-DSA, so these
    certificates are described by hand. Their classifications are asked of the profile, the
    way the parser would ask, so the same samples serve every profile.
    """
    def certificate(fingerprint: str, **kwargs: Any) -> CertificateData:
        return CertificateData(
            fingerprint_sha256=fingerprint * 64,
            not_before=datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
            not_after=datetime.datetime(2027, 6, 1, tzinfo=datetime.UTC),
            pub_key_classification=engine.classify_public_key(kwargs["pub_key_algo"]),
            sig_classification=engine.classify_signature(kwargs["sig_algo"]),
            **kwargs,
        )

    def tls13(hostname: str, fingerprints: list[str]) -> HostFinding:
        return HostFinding(
            target=Target(hostname=hostname, port=443, protocol="tls"), service="tls",
            version="TLSv1.3", tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384",
            negotiated_group="x25519", pq_status="not_supported",
            groups_supported=["x25519"], best_supported_group="x25519",
            certificate_fingerprints=[item * 64 for item in fingerprints],
        )

    return [
        {"id": "direct-sha1-intermediate",
         "finding": tls13("direct-sha1-intermediate.golden.example", ["1", "2"]),
         "certificates": [
             certificate("1", subject_cn="direct-sha1-intermediate.golden.example",
                         issuer="CN=Old CA", pub_key_algo="RSA", pub_key_size=2048,
                         sig_algo="sha256WithRSAEncryption", sig_hash="sha256"),
             certificate("2", subject_cn="Old CA", issuer="CN=Old Root", is_ca=True,
                         pub_key_algo="RSA", pub_key_size=2048,
                         sig_algo="sha1WithRSAEncryption", sig_hash="sha1"),
         ]},
        {"id": "direct-rsa1024-leaf",
         "finding": tls13("direct-rsa1024-leaf.golden.example", ["3", "4"]),
         "certificates": [
             certificate("3", subject_cn="direct-rsa1024-leaf.golden.example",
                         issuer="CN=Small CA", pub_key_algo="RSA", pub_key_size=1024,
                         sig_algo="sha256WithRSAEncryption", sig_hash="sha256"),
             certificate("4", subject_cn="Small CA", issuer="CN=Small Root", is_ca=True,
                         pub_key_algo="RSA", pub_key_size=4096,
                         sig_algo="sha384WithRSAEncryption", sig_hash="sha384"),
         ]},
        {"id": "direct-slh-dsa-chain",
         "finding": tls13("direct-slh-dsa-chain.golden.example", ["5", "6"]),
         "certificates": [
             certificate("5", subject_cn="direct-slh-dsa-chain.golden.example",
                         issuer="CN=Hash CA", pub_key_algo="SLH-DSA",
                         sig_algo="SLH-DSA-SHA2-128s"),
             certificate("6", subject_cn="Hash CA", issuer="CN=Hash CA", is_ca=True,
                         is_self_signed=True, pub_key_algo="SLH-DSA",
                         sig_algo="SLH-DSA-SHA2-128s"),
         ]},
        # An ML-DSA key read without its parameter set. ML-DSA-44, -65 and -87 are three
        # different answers, so which one this is, is not known.
        {"id": "direct-mldsa-parameter-set-not-read",
         "finding": tls13("direct-mldsa-parameter-set-not-read.golden.example", ["7", "8"]),
         "certificates": [
             certificate("7", subject_cn="direct-mldsa-parameter-set-not-read.golden.example",
                         issuer="CN=Lattice CA", pub_key_algo="ML-DSA", sig_algo="ML-DSA-87"),
             certificate("8", subject_cn="Lattice CA", issuer="CN=Lattice CA", is_ca=True,
                         is_self_signed=True, pub_key_algo="ML-DSA-87", sig_algo="ML-DSA-87"),
         ]},
    ]


# --------------------------------------------------------------------------------------
# Running them
# --------------------------------------------------------------------------------------

@contextlib.contextmanager
def _replaced(owner: Any, name: str, value: Any) -> Iterator[None]:
    """Swap one attribute and always put it back, so a test run is left as it was found."""
    original = getattr(owner, name)
    setattr(owner, name, value)
    try:
        yield
    finally:
        setattr(owner, name, original)


def _left_out(target: dict[str, Any], engine: RuleEngine) -> str | None:
    """Why a sample is left out under this profile, or None when it runs.

    A sample set at a level the profile does not have (the ISM's S and TS under NCS-2) is
    left out. It is not run at another level instead: that would be a different sample under
    the same name. The payload lists what was left out and why, so nothing goes quietly.
    """
    level = target.get("classification")
    levels = engine.rules.get("profile", {}).get("levels") or []
    if level is not None and level not in levels:
        return f"level {level} is not a level of {engine.profile_name}"
    return None


def _sample_groups() -> tuple[tuple[str, int, list[dict[str, Any]]], ...]:
    return (
        ("tls", 443, _tls_samples()),
        ("ssh", 22, _ssh_samples()),
        ("ipsec", 500, _ipsec_samples()),
        ("domain", 0, _domain_samples()),
    )


def _target(sample: dict[str, Any], protocol: str, port: int) -> Target:
    fields = {"hostname": f"{sample['id']}.golden.example", "port": port, "protocol": protocol}
    fields.update(sample["target"])
    return Target(**fields)


def _finish(finding: HostFinding, certificates: dict[str, CertificateData],
            scorer: Scorer, engine: RuleEngine) -> HostFinding:
    """Everything the scan loop does to a finding after the probe returns."""
    scorer.calculate_scores(finding, certificates, engine)
    scorer.assign_readiness_band(finding)
    scorer.list_validation_failures(finding)
    return finding


async def _probe_all(engine: RuleEngine) -> tuple[list[tuple[str, HostFinding]], dict[str, CertificateData]]:
    certificates: dict[str, CertificateData] = {}
    produced: list[tuple[str, HostFinding]] = []
    by_host: dict[str, dict[str, Any]] = {}

    async def collect_tls(self: Any, target: Target) -> HostObservation:
        sample = by_host[target.hostname]
        if "versions" not in sample or self.approved_versions is None:
            return sample["observation"]
        asked = tls_probe.older_versions(sample["observation"].tls_version, self.approved_versions)
        return dataclasses.replace(
            sample["observation"],
            older_versions_accepted=[name for name in asked if sample["versions"].get(name, False)],
            older_versions_not_observed=[name for name in asked if sample["versions"].get(name, False) is None],
        )

    async def accepts_version(self: Any, target: Target, version: str) -> bool | None:
        return by_host[target.hostname].get("versions", {}).get(version, False)

    async def enumerate_suites(hostname: str, *args: Any, **kwargs: Any) -> tuple[list[str], list[str], list[str]]:
        sample = by_host[hostname]
        return list(sample.get("accepted", [])), list(sample.get("refused", [])), list(sample.get("unanswered", []))

    async def observe_ssh(hostname: str, *args: Any, **kwargs: Any) -> SSHObservation:
        return by_host[hostname]["observation"]

    async def observe_ike(hostname: str, *args: Any, **kwargs: Any) -> IKEObservation:
        return by_host[hostname]["observation"]

    async def observe_domain(hostname: str, timeout: float, wanted: set[str], *args: Any, **kwargs: Any) -> DomainObservation:
        return _as_probed(by_host[hostname], wanted)

    groups = _sample_groups()
    async def encrypt_then_mac(
        self: Any, target: Target, cipher_suite: str | None, timeout: float | None = None, code: int | None = None
    ) -> bool | None:
        sample = by_host[target.hostname]
        # --deep asks about each accepted CBC suite the profile lists; the picked suite otherwise.
        if cipher_suite in sample.get("accepted_etm", {}):
            return sample["accepted_etm"][cipher_suite]
        return sample.get("encrypt_then_mac")

    async def dhe_group(self: Any, target: Target, timeout: float | None = None) -> str | None:
        return by_host[target.hostname].get("accepted_dhe")

    # What --deep asks on TLS 1.2. A sample that says nothing refuses every other curve, has a
    # named prime and staples nothing.
    async def accepted_dhe(self: Any, target: Target, timeout: float | None = None) -> tls_probe.ProbeResult:
        return tls_probe.ProbeResult(by_host[target.hostname].get("accepted_dhe", "dhe-2048"), "supported")

    async def judge_prime(self: Any, *args: Any) -> tuple[str, None]:
        return "safe", None

    async def tls12_groups(self: Any, target: Target, *args: Any) -> tuple[list[str], list[str]]:
        sample = by_host[target.hostname]
        return list(sample.get("tls12_groups", [])), list(sample.get("tls12_groups_unclear", []))

    async def staples_ocsp(self: Any, *args: Any) -> bool:
        return False

    with (
        _replaced(collectors.NativeTLSCollector, "collect_tls", collect_tls),
        _replaced(collectors.NativeTLSCollector, "accepted_dhe", accepted_dhe),
        _replaced(collectors.NativeTLSCollector, "judge_prime", judge_prime),
        _replaced(collectors.NativeTLSCollector, "tls12_groups", tls12_groups),
        _replaced(collectors.NativeTLSCollector, "staples_ocsp", staples_ocsp),
        _replaced(collectors.NativeTLSCollector, "encrypt_then_mac", encrypt_then_mac),
        _replaced(collectors.NativeTLSCollector, "dhe_group", dhe_group),
        _replaced(collectors.NativeTLSCollector, "accepts_version", accepts_version),
        _replaced(probes, "enumerate_cipher_suites", enumerate_suites),
        _replaced(probes, "probe_ssh", observe_ssh),
        _replaced(probes, "probe_ike", observe_ike),
        _replaced(probes, "probe_domain", observe_domain),
    ):
        for protocol, port, samples in groups:
            for sample in samples:
                if _left_out(sample["target"], engine):
                    continue
                target = _target(sample, protocol, port)
                by_host[target.hostname] = sample
                context = probes.ProbeContext(
                    engine=engine, certificates=certificates,
                    enumerate_ciphers=bool(sample.get("deep")),
                    revocation=_Told(sample["revocation"]) if "revocation" in sample else None,
                )
                finding = await probes.probe_for(target.protocol)(target, context)
                produced.append((sample["id"], finding))
    return produced, certificates


def build(profile: str = PROFILE) -> tuple[dict[str, Any], str]:
    """The golden payload and the HTML report, for one profile."""
    engine = RuleEngine(profile)
    scorer = Scorer(engine)

    produced, certificates = asyncio.run(_probe_all(engine))
    for sample in _direct_samples(engine):
        for certificate in sample["certificates"]:
            certificates[certificate.fingerprint_sha256] = certificate
        produced.append((sample["id"], sample["finding"]))
    findings = [_finish(finding, certificates, scorer, engine) for _, finding in produced]

    metadata = {
        **METADATA,
        "profile": engine.profile_name,
        "rules_version": engine.rules.get("profile", {}).get("rules_version"),
    }

    def reporter(**kwargs: Any) -> reporters.Reporter:
        return reporters.Reporter(
            findings, certificates, engine.profile_name, engine=engine, metadata=metadata, **kwargs
        )

    def terminal(**kwargs: Any) -> list[str]:
        buffer = io.StringIO()

        def console(*args: Any, **options: Any) -> Console:
            return Console(file=buffer, width=160, no_color=True, force_terminal=False,
                           legacy_windows=False, emoji=False)

        with _replaced(reporters, "Console", console):
            reporter(**kwargs).write_terminal()
        return [line.rstrip() for line in buffer.getvalue().splitlines()]

    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        reporter().write_csv(str(base / "findings.csv"))
        with (base / "findings.csv").open(newline="", encoding="utf-8") as handle:
            csv_rows = list(csv.reader(handle))
        write_markdown(base / "summary.md", findings, certificates, engine, metadata)
        markdown = (base / "summary.md").read_text(encoding="utf-8").splitlines()
        write_sarif(base / "findings.sarif", findings, certificates, engine, metadata)
        sarif = json.loads((base / "findings.sarif").read_text(encoding="utf-8"))
        reporter().write_html(str(base / "report.html"))
        html = (base / "report.html").read_text(encoding="utf-8")

    cbom = build_cbom(
        findings, certificates, rules_version=str(metadata["rules_version"]),
        operator=metadata["operator"], engagement=metadata["engagement"], engine=engine,
    )
    cbom["metadata"]["timestamp"] = METADATA["scan_time"]

    def action(item: Any) -> dict[str, Any]:
        return {"priority": item.priority, "effort": item.effort, "action": item.action,
                "why": item.why, "trigger": item.trigger, "hosts": item.hosts}

    verify_cases = {
        "hybrid, RSA chain": (
            {"group": "X25519MLKEM768", "pq_groups": ["X25519MLKEM768"], "tls_version": "TLSv1.3",
             "cipher_suite": "TLS_AES_256_GCM_SHA384", "leaf_signature": "sha256WithRSAEncryption",
             "intermediate_signatures": ["sha256WithRSAEncryption"], "leaf_hash": "sha256",
             "intermediate_hashes": ["sha256"], "leaf_key": "RSA 2048",
             "leaf_not_after": "Jun  1 00:00:00 2027 GMT"},
            {"criticality": "medium", "data_lifetime_years": 0}),
        "classical TLS 1.2, P-256 leaf past 2030": (
            {"group": "secp256r1", "pq_groups": [], "tls_version": "TLSv1.2",
             "cipher_suite": "ECDHE-ECDSA-AES128-SHA256", "leaf_signature": "ecdsa-with-SHA256",
             "intermediate_signatures": ["ecdsa-with-SHA384"], "leaf_hash": "sha256",
             "intermediate_hashes": ["sha384"], "leaf_key": "EC 256", "leaf_curve": "secp256r1",
             "leaf_not_after": "Jun  1 00:00:00 2032 GMT",
             "validation_failures": ["expired"]},
            {"criticality": "high", "data_lifetime_years": 12, "classification": "TS"}),
        "not measured": (
            {"group": "unknown", "leaf_signature": "sha1WithRSAEncryption", "leaf_hash": "sha1",
             "leaf_key": "RSA 1024"},
            {"criticality": "low"}),
    }

    payload = {
        "about": "Offline golden file. Rewrite with `python tools/golden.py --write` only "
                 "when a change in results has been agreed.",
        "profile": {"name": engine.profile_name, "rules_version": metadata["rules_version"]},
        "tls_probe": {
            "tls_groups": tls_probe.tls_groups(),
            "default_client_groups": tls_probe.default_client_groups(),
            "pq_groups_offered": collectors.NativeTLSCollector().pq_groups,
        },
        "samples": [
            {
                "id": sample_id,
                "finding": json.loads(finding.model_dump_json()),
                "actions": [action(item) for item in actions_for(finding, engine)],
            }
            for (sample_id, _), finding in zip(produced, findings, strict=True)
        ],
        "certificates": {
            key: json.loads(value.model_dump_json()) for key, value in sorted(certificates.items())
        },
        "consolidated_actions": [action(item) for item in consolidate(findings, engine)],
        "independent_scores": {
            name: list(independent_scores(actual, target, profile))
            for name, (actual, target) in verify_cases.items()
            if not _left_out(target, engine)
        },
        "outputs": {
            "csv": csv_rows,
            "markdown": markdown,
            "sarif": sarif,
            "cbom": cbom,
            "terminal_simple": terminal(simple=True),
            # No --explain view: it prints the two explanation fields every sample already
            # carries, and tripled the size of this file to say them again.
            "terminal_details": terminal(wide=True),
        },
    }
    left_out = [
        {"id": sample["id"], "why": why}
        for _, _, samples in _sample_groups() for sample in samples
        if (why := _left_out(sample["target"], engine))
    ] + [
        {"id": f"independent score: {name}", "why": why}
        for name, (_, target) in verify_cases.items() if (why := _left_out(target, engine))
    ]
    if left_out:
        # Only when there is something to say, so a profile that runs every sample keeps
        # the file it had.
        payload["left_out"] = left_out
    return payload, html


def render(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def paths(profile: str = PROFILE) -> tuple[Path, Path]:
    return GOLDEN_DIR / f"{profile}.json", GOLDEN_DIR / f"{profile}.report.html"


def differences(profile: str = PROFILE) -> list[str]:
    """Unified diff lines between the stored files and a fresh build. Empty means identical."""
    payload, html = build(profile)
    lines: list[str] = []
    for path, fresh in zip(paths(profile), (render(payload), html), strict=True):
        stored = path.read_text(encoding="utf-8") if path.exists() else ""
        lines.extend(difflib.unified_diff(
            stored.splitlines(), fresh.splitlines(),
            fromfile=f"stored/{path.name}", tofile=f"fresh/{path.name}", lineterm="", n=2,
        ))
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--profile", default=PROFILE)
    parser.add_argument("--write", action="store_true", help="rewrite the stored golden file")
    arguments = parser.parse_args()

    if arguments.write:
        payload, html = build(arguments.profile)
        json_path, html_path = paths(arguments.profile)
        json_path.write_text(render(payload), encoding="utf-8")
        html_path.write_text(html, encoding="utf-8")
        print(f"wrote {json_path.relative_to(ROOT)} and {html_path.relative_to(ROOT)} "
              f"({len(payload['samples'])} samples)")
        return 0

    diff = differences(arguments.profile)
    if diff:
        print("\n".join(diff[:400]))
        print(f"\ngolden file differs: {len(diff)} diff lines")
        return 1
    print("golden file identical")
    return 0


if __name__ == "__main__":
    sys.exit(main())
