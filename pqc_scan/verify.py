"""Cross-check scanner observations against local OpenSSL output."""
from __future__ import annotations

import csv
import datetime
import json
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from decimal import Decimal
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

from pqc_scan.revocation import FINDING as REVOKED

SIGNATURE_NOT_ACCEPTED = "tls_signature_not_accepted"
PQ_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"]
ALIASES = {
    "prime256v1": "secp256r1",
    "p-256": "secp256r1",
    "prime384v1": "secp384r1",
    "p-384": "secp384r1",
    "curve25519": "x25519",
}
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
VERIFY_FAILURES = {
    "self-signed certificate in certificate chain": "untrusted_root",
    "unable to verify the first certificate": "incomplete_chain_or_unknown_issuer",
    "unable to get local issuer certificate": "incomplete_chain_or_unknown_issuer",
    "certificate has expired": "expired",
    "hostname mismatch": "hostname_mismatch",
    "self-signed certificate": "self_signed",
}


@dataclass(frozen=True)
class CommandResult:
    output: str
    returncode: int | None
    timed_out: bool


@dataclass
class VerifyResult:
    host: str
    status: str
    fields: list[str] = field(default_factory=list)
    values: dict[str, Any] = field(default_factory=dict)
    reason: str | None = None


def normalize_group(group: str | None) -> str:
    value = (group or "unknown").strip().lower()
    return ALIASES.get(value, value)


def run_command(command: list[str], timeout: float, stdin: bytes = b"") -> CommandResult:
    try:
        process = subprocess.run(command, input=stdin, capture_output=True, timeout=timeout)
        output = process.stdout.decode("utf-8", "ignore") + process.stderr.decode("utf-8", "ignore")
        return CommandResult(output, process.returncode, False)
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout.decode("utf-8", "ignore") if isinstance(error.stdout, bytes) else (error.stdout or "")
        stderr = error.stderr.decode("utf-8", "ignore") if isinstance(error.stderr, bytes) else (error.stderr or "")
        return CommandResult(stdout + stderr, None, True)


def openssl_version(timeout: float = 10.0) -> tuple[str, tuple[int, int] | None]:
    """The local OpenSSL, as text and as a (major, minor) pair.

    The single place in the tool that asks the binary what it is. Never raises: OpenSSL is
    optional for scanning, so a machine without it reports "not found" and carries on.
    """
    try:
        result = run_command(["openssl", "version"], timeout)
    except Exception as error:  # no binary, no permission, nothing on PATH
        return f"not found ({error})", None
    text = result.output.strip()
    match = re.search(r"OpenSSL\s+(\d+)\.(\d+)", text)
    if match is None:
        return text or "not found", None
    return text, (int(match.group(1)), int(match.group(2)))


def _trim_library_half(text: str) -> str:
    """Drop the "(Library: ...)" half when it repeats the binary's own version."""
    if "(Library: " in text:
        binary, _, library = text.partition("(Library: ")
        if binary.strip() == library.rstrip(") ").strip():
            return binary.strip()
    return text


def openssl_display(timeout: float = 5.0) -> str:
    """The same version, trimmed for display.

    OpenSSL repeats itself when the binary and the library report separately:
    "OpenSSL 3.6.4 ... (Library: OpenSSL 3.6.4 ...)". The second half is only worth showing
    when the two actually differ, which is the case that explains a surprising result.
    """
    text, _ = openssl_version(timeout)
    return _trim_library_half(text) or "not found"


def s_client(host: str, port: int, protocol: str | None, timeout: float, extra: tuple[str, ...] = ()) -> CommandResult:
    command = ["openssl", "s_client", "-showcerts", "-connect", f"{host}:{port}", "-servername", host, *extra]
    cafile = __import__("ssl").get_default_verify_paths().cafile
    if cafile:
        command.extend(["-CAfile", cafile])
    if protocol and protocol.startswith("starttls:"):
        command.extend(["-starttls", protocol.split(":", 1)[1]])
    return run_command(command, timeout)


def parse_group(output: str) -> str:
    match = re.search(r"Negotiated\s+(?:TLS1\.3\s+)?group:\s*(\S+)", output, re.I)
    if match:
        return match.group(1)
    match = re.search(r"(?:Server|Peer)\s+Temp\s+Key:\s*(.+)", output, re.I)
    if match:
        parts = [part.strip() for part in match.group(1).split(",")]
        return parts[1] if len(parts) == 3 else parts[0]
    return "unknown"


def parse_version(output: str) -> str | None:
    for pattern in (r"Protocol\s*(?:version)?\s*:\s*(TLSv[\d.]+)", r"New,\s*(TLSv[\d.]+),", r"^\s*(TLSv[\d.]+),\s*Cipher"):
        match = re.search(pattern, output, re.M)
        if match:
            return match.group(1)
    return None


def certificate_facts(pem: str, timeout: float = 10.0) -> dict[str, str]:
    result = run_command(["openssl", "x509", "-noout", "-text"], timeout, pem.encode())
    patterns = {
        "sig": r"Signature Algorithm:\s*(\S+)",
        "key": r"Public Key Algorithm:\s*(\S+)",
        # OpenSSL 4 says "(384 bit field, 192 bit security level)" for a curve.
        "bits": r"Public-Key:\s*\((\d+) bit",
        "not_after": r"Not After\s*:\s*(.+)",
    }
    # Walrus, so each pattern is searched once rather than twice.
    facts = {
        name: (match.group(1).strip() if (match := re.search(pattern, result.output)) else "?")
        for name, pattern in patterns.items()
    }
    hash_match = re.search(r"Signature Algorithm:\s*(?:ecdsa-with-|sha|rsa(?:ssapsswith)?-)?(sha\d+)", result.output, re.I)
    facts["hash"] = hash_match.group(1).lower() if hash_match else "?"
    curve_match = re.search(r"ASN1 OID:\s*(\S+)", result.output, re.I)
    facts["curve"] = curve_match.group(1).lower() if curve_match else "?"
    return facts


def _extension(text: str, name: str) -> tuple[bool, str] | None:
    """One X.509 extension in `openssl x509 -text`: whether it is critical, and its lines."""
    match = re.search(rf"^( +)(?:X509v3 )?{name}:(.*)\n((?:\1 +.*\n|\s*\n)*)", text, re.M)
    return None if match is None else ("critical" in match.group(2), match.group(3))


def certificate_details(pem: str, timeout: float = 10.0) -> dict[str, Any]:
    """What the rules on certificates need to know of one, read by OpenSSL."""
    text = run_command(["openssl", "x509", "-noout", "-text", "-nameopt", "RFC2253"], timeout, pem.encode()).output
    times = re.findall(r"(UTCTIME|GENERALIZEDTIME)", run_command(["openssl", "asn1parse"], timeout, pem.encode()).output)

    def one(pattern: str) -> str:
        match = re.search(pattern, text)
        return match.group(1).strip() if match else ""

    def date(name: str) -> datetime.datetime | None:
        try:
            return datetime.datetime.strptime(
                one(rf"{name}\s*:\s*(.+)").replace("GMT", "+0000"), "%b %d %H:%M:%S %Y %z",
            )
        except ValueError:
            return None

    basic, usage = _extension(text, "Basic Constraints"), _extension(text, "Key Usage")
    names = {key: _extension(text, f"{key} Key Identifier") for key in ("Authority", "Subject")}
    # A long serial number is on the next line in hex, and a negative one says so.
    serial = re.search(r"Serial Number:\s*(\(Negative\))?\s*(-?\d+ \(|[0-9a-f]{2}(?::[0-9a-f]{2})+)", text)
    algorithm = one(r"Signature Algorithm:\s*(\S+)")
    digest = re.search(r"sha(?:3-|512-)?\d+|shake\d+|md5", (
        one(r"Hash Algorithm:\s*(\S+)") if "pss" in algorithm.lower() else algorithm
    ).lower())
    return {
        "pem": pem, "subject": one(r"Subject:\s*(.*)"), "issuer": one(r"Issuer:\s*(.*)"),
        "version": one(r"Version:\s*(\d+)"), "hash": digest.group(0) if digest else None,
        "serial": serial.group(2) if serial else "", "serial_negative": bool(serial and serial.group(1)),
        "not_before": date("Not Before"), "not_after": date("Not After"), "times": times[:2],
        "key": one(r"Public Key Algorithm:\s*(\S+)"), "bits": one(r"Public-Key:\s*\((\d+) bit"),
        "curve": one(r"ASN1 OID:\s*(\S+)"), "exponent": one(r"Exponent:\s*(\d+)"),
        "ca": bool(basic and "CA:TRUE" in basic[1]), "ca_critical": bool(basic and basic[0]),
        "signs": bool(usage and "Certificate Sign" in usage[1]),
        **{f"{key.lower()}_key": "".join(re.findall(r"\b[0-9A-F]{2}\b", found[1].split("DirName")[0])) if found else ""
           for key, found in names.items()},
        "names": bool(_extension(text, "Subject Alternative Name")),
        "revocation": "URI:" in (_extension(text, "CRL Distribution Points") or (False, ""))[1]
        or "OCSP - URI:" in (_extension(text, "Authority Information Access") or (False, ""))[1],
        "no_revocation": bool(_extension(text, "(?:No Revocation Available|2\\.5\\.29\\.56)")),
    }


def _made_signature(issuer: dict[str, Any], certificate: dict[str, Any], timeout: float) -> bool:
    """Whether OpenSSL accepts the certificate's signature under this issuer's key."""
    with tempfile.TemporaryDirectory() as folder:
        paths = [Path(folder) / name for name in ("issuer.pem", "certificate.pem")]
        for path, item in zip(paths, (issuer, certificate), strict=True):
            path.write_text(item["pem"], encoding="ascii")
        result = run_command([
            "openssl", "verify", "-partial_chain", "-no_check_time", "-auth_level", "0",
            "-trusted", str(paths[0]), str(paths[1]),
        ], timeout)
    # An issuer that is not marked as a CA is rejected for that, after its key was found right.
    return result.returncode == 0 or bool(re.search(r"error (?:24|79|32) at", result.output))


def _certificate_points(engine: Any, chain: list[dict[str, Any]], weights: dict[str, Any], timeout: float = 10.0) -> int:
    """The points for what a profile asks of the certificates themselves, worked out from
    OpenSSL's reading of them: strength of the signing key and of the hash, RFC 5280, an address
    for revocation, and the limits by role. Each finding counts once."""
    from pqc_scan.profile import canonical_group, canonical_key_type

    def itself(item: dict[str, Any]) -> bool:
        same_key = not item["authority_key"] or not item["subject_key"] or item["authority_key"] == item["subject_key"]
        return bool(item["subject"] == item["issuer"] and same_key)

    def key_name(item: dict[str, Any]) -> str:
        return str(canonical_group(item["curve"] or None) or canonical_key_type(item["key"]) or "").lower()

    def signer(item: dict[str, Any]) -> dict[str, Any] | None:
        if itself(item):
            return item
        named = [other for other in chain if other["pem"] != item["pem"] and other["subject"] == item["issuer"]]
        return next((other for other in named[:4] if _made_signature(other, item, timeout)), None)

    strengths = engine.rules.get("certificate_key_strength") or {}
    curves = {str(canonical_group(name)).lower(): int(bits) for name, bits in (strengths.get("curves") or {}).items()}

    def strength(item: dict[str, Any]) -> int | None:
        if key_name(item) in curves:
            return curves[key_name(item)]
        for name, sizes in (strengths.get("sizes") or {}).items():
            if str(name).lower() == key_name(item) and item["bits"]:
                return max((int(bits) for size, bits in sizes.items() if int(size) <= int(item["bits"])), default=0)
        return None

    def accepted_hashes(item: dict[str, Any]) -> list[str] | None:
        best: tuple[int, list[str]] | None = None
        for row, names in (engine.rules.get("certificate_hash_strength") or {}).items():
            name, _, size = str(row).partition(" ")
            if str(canonical_group(name)).lower() == key_name(item) and int(size or 0) <= int(item["bits"] or 0):
                best = max(best or (-1, []), (int(size or 0), names))
        return best[1] if best else None

    def breaks_the_rfc(item: dict[str, Any], leaf: bool) -> bool:
        octets = item["serial"].split(":") if ":" in item["serial"] else []
        long_serial = len(octets) + (bool(octets) and int(octets[0], 16) > 127) > 20
        nothing = not octets and int(item["serial"].split(" ")[0] or 0) <= 0
        wrong_time = any(
            when is not None and kind != ("UTCTIME" if when.year < 2050 else "GENERALIZEDTIME")
            for kind, when in zip(item["times"], (item["not_before"], item["not_after"]), strict=False)
        )
        if item["serial_negative"] or long_serial or nothing or wrong_time or (leaf and not item["names"]):
            return True
        if not itself(item) and not item["authority_key"]:
            return True
        if item["version"] != "3":
            return False
        if not item["ca"]:
            return bool(item["signs"]) or any(made is item for made in signers.values())
        return not item["ca_critical"] or not item["subject_key"] or (not item["signs"] and not itself(item))

    signers = {index: signer(item) for index, item in enumerate(chain) if not itself(item)}
    found: set[str] = set()
    judged = engine.judged_roles()
    for index, item in enumerate(chain):
        made = signers.get(index, item)
        if made is not None and item["hash"]:
            accepted = accepted_hashes(made)
            if engine.check_on("certificate.hash_strength") and accepted is not None and item["hash"] not in accepted:
                found.add("certificate_hash_below_key_strength")
        if made is not None and made is not item and engine.check_on("certificate.issuer_strength"):
            own, signing = strength(item), strength(made)
            if own is not None and signing is not None and signing < own:
                found.add("certificate_issuer_weaker_than_key")
        if engine.check_on("certificate.rfc5280") and breaks_the_rfc(item, index == 0):
            found.add("certificate_not_rfc5280")
        if (
            engine.check_on("certificate.revocation_address") and not itself(item) and not item["revocation"]
            and not (item["no_revocation"] and not item["ca"])
        ):
            found.add("certificate_no_revocation_address")
        role = "leaf" if index == 0 else "root" if itself(item) else "intermediate"
        limits = (engine.rules.get("certificates") or {}).get(role) or {}
        if role not in judged:
            continue
        kind = canonical_key_type(item["key"])
        rules = (engine.rules.get("key_sizes") or {}).get(kind) or {}
        if engine.check_on("certificate.key_size"):
            # The leaf's own size and curve are counted where they always were.
            if rules and item["bits"] and int(item["bits"]) < engine.minimum_key_bits(kind, role):
                found.add("leaf_size" if role == "leaf" else "size")
            if rules.get("minimum_exponent") and item["exponent"] and int(item["exponent"]) < rules["minimum_exponent"]:
                found.add("exponent")
        allowed = limits.get("allowed_curves")
        if (
            engine.check_on("certificate.curves") and allowed is not None and item["curve"]
            and canonical_group(item["curve"]) not in {canonical_group(name) for name in allowed}
        ):
            found.add("leaf_curve" if role == "leaf" else "curve")
        if (
            engine.check_on("certificate.validity") and limits.get("max_days") is not None
            and item["not_before"] and item["not_after"]
            and (item["not_after"] - item["not_before"]).days > limits["max_days"]
        ):
            found.add("certificate_validity_too_long")
    small = (weights.get("key_size") or {}).get("below_minimum", 0)
    points = {
        "size": 0 if "leaf_size" in found else small, "exponent": small, "leaf_size": 0, "leaf_curve": 0,
        "curve": 0 if "leaf_curve" in found else weights.get("classification_curve_violation", 0),
    }
    return sum(int(points[name]) if name in points else int(weights[name]) for name in found)


def parse_verify_failures(output: str) -> set[str]:
    match = re.search(r"Verify return code:\s*\d+\s*\(([^)]+)\)", output, re.I)
    if not match:
        return set()
    reason = match.group(1).lower()
    for text, mapped in VERIFY_FAILURES.items():
        if text in reason:
            return {mapped}
    return set()


def _normalized(value: Any) -> str:
    return str(value or "?").strip().lower()


def _normalized_key(value: str) -> str:
    normalized = _normalized(value)
    normalized = normalized.replace("id-ecpublickey", "ecdsa").replace("rsaencryption", "rsa")
    return normalized


def _normalized_date(value: str) -> str:
    text = str(value or "?").strip()
    try:
        parsed = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return _normalized(text)
    return parsed.astimezone(datetime.UTC).date().isoformat()


def load_scan(path: str | Path) -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:
    with Path(path).open() as handle:
        data = json.load(handle)
    certificates = data.get("certs", {})
    return {
        f"{finding['target']['hostname']}:{finding['target']['port']}": (finding, certificates)
        for finding in data.get("findings", [])
    }


def scan_profile(path: str | Path) -> str | None:
    """The profile a scan was judged by, so that a second look uses the same one."""
    with Path(path).open() as handle:
        name = json.load(handle).get("profile")
    return str(name) if name else None


def compare_host(row: dict[str, str], scan_entry: tuple[dict[str, Any], dict[str, Any]] | None, timeout: float, probe_pq: bool = False, ask_groups: list[str] | None = None) -> VerifyResult:
    host = row["hostname"]
    port = int(row.get("port") or 443)
    protocol = row.get("protocol") or ""
    key = f"{host}:{port}"
    finding, certificates = scan_entry if scan_entry else (None, {})
    verify_extra = ("-tls1_1", "-cipher", "DEFAULT:@SECLEVEL=0") if finding and finding.get("obsolete_tls_only") else ()
    result = s_client(host, port, protocol, timeout, verify_extra)
    pems = PEM_RE.findall(result.output)
    not_testable_reason = finding.get("not_testable_reason") if finding else None
    if not pems and not_testable_reason:
        return VerifyResult(key, "NOT_TESTABLE", reason=not_testable_reason)
    if not pems and finding:
        return VerifyResult(key, "DIFF", ["openssl_connection"], {"scan": "connected", "openssl": "not_testable"}, "openssl_no_certificate")
    if not pems and result.timed_out:
        return VerifyResult(key, "DIFF", ["scanner_connection"], {"scan": "not_testable", "openssl": "timed_out"}, "scanner_not_testable")
    if not pems:
        return VerifyResult(key, "NOT_TESTABLE", reason="openssl_no_certificate")
    facts = [certificate_facts(pem, timeout) for pem in pems]
    verify_output = s_client(host, port, protocol, timeout, (*verify_extra, "-verify_hostname", host)).output
    scan_certs = finding.get("certificate_fingerprints", []) if finding else []
    scan_leaf = certificates.get(scan_certs[0], {}) if scan_certs else {}
    expected = {
        "tls_version": (finding or {}).get("tls_version"),
        "group": normalize_group((finding or {}).get("negotiated_group")),
        "certificate_count": len(scan_certs),
        "leaf_signature": scan_leaf.get("sig_algo", "?"),
        "leaf_hash": scan_leaf.get("sig_hash", "?"),
        "leaf_key": f"{scan_leaf.get('pub_key_algo', '?')} {scan_leaf.get('pub_key_size', '?')}",
        "leaf_curve": normalize_group(scan_leaf.get("pub_key_curve")) if scan_leaf.get("pub_key_curve") else "?",
        "leaf_not_after": str(scan_leaf.get("not_after", "?")),
        "intermediate_signatures": [certificates.get(fingerprint, {}).get("sig_algo", "?") for fingerprint in scan_certs[1:]],
        "intermediate_hashes": [certificates.get(fingerprint, {}).get("sig_hash", "?") for fingerprint in scan_certs[1:]],
        "validation_failures": sorted(
            failure.split("(")[-1].rstrip(")") for failure in (finding or {}).get("validation_failures", [])
            # OpenSSL is not asked about either of these.
            if not failure.startswith((REVOKED, SIGNATURE_NOT_ACCEPTED))
        ),
    }
    actual = {
        "tls_version": parse_version(result.output),
        "group": normalize_group(parse_group(result.output)),
        "certificate_count": len(pems),
        "leaf_signature": facts[0]["sig"],
        "leaf_hash": facts[0].get("hash", "?"),
        "leaf_key": f"{facts[0]['key']} {facts[0]['bits']}",
        # Normalised, so a curve OpenSSL calls "prime256v1" compares equal to the "secp256r1"
        # the scanner reports. The un-normalised duplicate below this line silently won and
        # made every ECDSA host look like a mismatch in `pqc verify`.
        "leaf_curve": (
            normalize_group(facts[0].get("curve", "?"))
            if facts[0].get("curve", "?") != "?" else "?"
        ),
        "cipher_suite": (cipher_match.group(1) if (cipher_match := re.search(r"(?:Cipher is|Cipher:)\s*(\S+)", result.output, re.I)) else "?"),
        "leaf_not_after": facts[0]["not_after"],
        "intermediate_signatures": [fact["sig"] for fact in facts[1:]],
        "intermediate_hashes": [fact.get("hash", "?") for fact in facts[1:]],
        "validation_failures": sorted(parse_verify_failures(verify_output)),
        # OpenSSL is not asked whether a certificate was revoked, so that is taken from the scan.
        "revoked": any(failure.startswith(REVOKED) for failure in (finding or {}).get("validation_failures", [])),
        # Nor which signature the server made in the TLS 1.2 handshake: the scheme the scan found
        # not accepted, or None.
        "signature_not_accepted": next((
            str(((finding or {}).get("observations") or {}).get("tls_signature_scheme") or "not named")
            for failure in (finding or {}).get("validation_failures", []) if failure.startswith(SIGNATURE_NOT_ACCEPTED)
        ), None),
        "chain": [certificate_details(pem, timeout) for pem in pems],
    }
    def _differs(name: str) -> bool:
        want: Any = expected[name]
        got: Any = actual[name]
        if isinstance(want, list):
            return [_normalized(item) for item in want] != [_normalized(item) for item in got]
        if name == "leaf_key":
            return _normalized_key(str(want)) != _normalized_key(str(got))
        if name == "leaf_not_after":
            return _normalized_date(str(want)) != _normalized_date(str(got))
        return _normalized(want) != _normalized(got)

    differences = [
        name for name in expected
        if expected[name] not in (None, "?") and _differs(name)
    ]
    if probe_pq and actual["tls_version"] == "TLSv1.3":
        actual["pq_groups"] = [group for group in PQ_GROUPS if normalize_group(parse_group(s_client(host, port, protocol, timeout, ("-groups", group, "-tls1_3")).output)) == group.lower()]
    if ask_groups and actual["tls_version"] == "TLSv1.3":
        actual["accepted_groups"] = [
            group for group in ask_groups if normalize_group(group) != actual["group"]
            and normalize_group(parse_group(s_client(host, port, protocol, timeout, ("-groups", group, "-tls1_3")).output)) == normalize_group(group)
        ]
    return VerifyResult(key, "DIFF" if differences else "MATCH", differences, {"scan": expected, "openssl": actual})


def _groups_to_ask(profile_name: str | None, level: str | None) -> list[str]:
    """The TLS 1.3 groups that cost points under this profile where a server accepts them."""
    from pqc_scan.parsers import RuleEngine
    from pqc_scan.tls_probe import tls_groups

    engine = RuleEngine(profile_name).at(level or None)
    if not engine.check_on("tls.accepted_groups"):
        return []
    classes = {name: engine.classify_key_exchange(name) for name in tls_groups()}
    return [name for name, found in classes.items()
            if engine.is_not_accepted(found) or engine.class_findings("tls.accepted_groups", found)]


def verify_hosts(input_path: str, scan_path: str, host: str | None = None, timeout: float = 15.0, probe_pq: bool = False, scores: bool = False) -> list[VerifyResult]:
    """Compare each host. With `scores`, a TLS 1.3 server is also asked for the groups that cost
    points, one connection each."""
    scan = load_scan(scan_path)
    judged_by = scan_profile(scan_path) if scores else None
    with Path(input_path).open() as handle:
        rows = list(csv.DictReader(line for line in handle if not line.lstrip().startswith("#")))
    results = []
    for row in rows:
        if host and row["hostname"] != host:
            continue
        entry = scan.get(f"{row['hostname']}:{int(row.get('port') or 443)}")
        ask = _groups_to_ask(judged_by, (entry[0].get("target") or {}).get("classification")) if scores and entry else []
        results.append(compare_host(row, entry, timeout, probe_pq, ask))
    return results


def _class_finding_points(engine: Any, side: dict[str, Any], seen: list[tuple[str, str | None]]) -> int:
    """The points one side of the score gives to findings raised by classification, once
    per finding, for the algorithms this check can see."""
    own = side.get("class_findings") or {}
    raised = {key for table, classification in seen for key in engine.class_findings(table, classification)}
    return sum(int(own[key]) for key in raised if key in own)


def independent_scores(actual: dict[str, Any], target: dict[str, Any], profile_name: str | None = None) -> tuple[int | None, int | None]:
    """Recompute scores from OpenSSL facts without calling the scanner scorer."""
    from pqc_scan.parsers import RuleEngine, cipher_match_name
    from pqc_scan.profile import suite_iana_name

    # The same weights file the scanner used, read as data. The arithmetic below is this
    # function's own, which is the point of an independent check.
    # At the target's level, like the scanner: a level may replace the key exchange, hash,
    # signature and key size tables, and a score worked out from the base tables would then
    # disagree with the scan for no reason on the wire.
    engine = RuleEngine(profile_name).at(target.get("classification") or None)
    weights = engine.scoring
    criticality = target.get("criticality", "medium")
    # Decimal, as the rule file writes them: in floating point 90 x 0.7 is just under 63.
    c_mult = Decimal(str(weights["confidentiality"]["criticality_multiplier"][criticality]))
    a_mult = Decimal(str(weights["authentication"]["criticality_multiplier"][criticality]))

    group = actual.get("group", "unknown")
    pq_offered = bool(actual.get("pq_groups"))
    tls_rules = engine.rules.get("tls", {})
    protocol_weights = weights["confidentiality"].get("protocol", {})
    if group == "unknown":
        confidentiality = None
    else:
        group_class = engine.classify_key_exchange(group)
        base = weights["confidentiality"]["key_exchange"][group_class]
        if not pq_offered:
            base += weights["confidentiality"]["no_pq_group_offered"]
        tls_version = actual.get("tls_version")
        # The same switches the scanner obeys: a check the profile has off is not charged.
        if engine.check_on("tls.version") and tls_version not in tls_rules["approved_versions"]:
            base += protocol_weights["tls_version_not_approved"]
        cipher_name = cipher_match_name(str(actual.get("cipher_suite", "")))
        symmetric = tls_rules.get("symmetric", {})
        if engine.check_on("tls.cipher_family") and cipher_name and not engine.in_required_family("tls", cipher_name):
            base += protocol_weights["cipher_not_aes_gcm"]
        for classification in engine.classes[1:] if engine.check_on("tls.symmetric") else []:
            if any(token and token in cipher_name for token in symmetric.get(classification, [])):
                base += protocol_weights[f"symmetric_{classification.lower()}"]
        if (
            engine.check_on("tls.forward_secrecy")
            and tls_version != "TLSv1.3" and cipher_name
            and not any(token in cipher_name for token in ("ecdhe", "dhe"))
        ):
            base += protocol_weights["no_forward_secrecy"]
        if engine.check_on("tls.cipher_suites") and actual.get("cipher_suite") and tls_version:
            listed = (tls_rules.get("cipher_suites") or {}).get(tls_version) or []
            if suite_iana_name(str(actual["cipher_suite"])) not in listed:
                base += protocol_weights["cipher_suite_not_accepted"]
        # A readiness state may raise a note that carries a token weight (profile-spec 4.2).
        notes = weights["confidentiality"].get("informational") or {}
        for state in engine.rules.get("pq_readiness", []):
            only_for = state.get("finding_only_for")
            if (
                group_class in state.get("from", [])
                and state.get("finding") in notes
                and (only_for is None or str(group).lower() in {str(name).lower() for name in only_for})
            ):
                note = notes[state["finding"]]
                base += min(note, weights["confidentiality"].get("informational_note_cap", note))
        lifetime = int(target.get("data_lifetime_years") or 0)
        if lifetime > 10:
            base += weights["confidentiality"]["data_lifetime_years"]["over_10"]
        elif lifetime >= 5:
            base += weights["confidentiality"]["data_lifetime_years"]["5_to_10"]
        accepted = [engine.classify_key_exchange(name) for name in actual.get("accepted_groups") or []]
        if engine.check_on("tls.accepted_groups") and any(engine.is_not_accepted(found) for found in accepted):
            base += protocol_weights.get("unapproved_group_accepted", 0)
        base += _class_finding_points(engine, weights["confidentiality"], [
            ("key_exchange_groups", group_class), *(("tls.accepted_groups", found) for found in accepted)])
        confidentiality = min(weights["confidentiality"]["cap"], int(base * c_mult))

    signatures = [actual.get("leaf_signature", "?"), *list(actual.get("intermediate_signatures", []))]
    signature_classes = [engine.classify_signature(signature) for signature in signatures]
    weakest = max(signature_classes, key=engine.severity) if signature_classes else None
    authentication = weights["authentication"]["signature_algorithm"][weakest] if weakest else 0
    hashes = [str(actual.get("leaf_hash", "")).lower(), *(str(value).lower() for value in actual.get("intermediate_hashes", []))]
    # The worst hash in the chain, by the profile's own hash table. This used to carry its own
    # short list of hash names, which could not follow a second profile.
    class_of_hash = {
        str(name).lower(): classification
        for classification, names in engine.rules.get("hashes", {}).items()
        for name in names or []
    }
    hash_classes = [class_of_hash[name] for name in hashes if name in class_of_hash]
    if hash_classes:
        authentication += weights["authentication"]["hashes"][max(hash_classes, key=engine.severity)]
    # A handshake signature that is not accepted adds the points the profile gives its scheme, or
    # counts as one more validation failure.
    scheme = actual.get("signature_not_accepted")
    scheme_points = (weights["authentication"].get("tls_signature_points") or {}).get(scheme)
    authentication += scheme_points or 0
    failed = len(actual.get("validation_failures", [])) + bool(actual.get("revoked"))
    failed += scheme is not None and scheme_points is None
    authentication += min(
        weights["authentication"]["validation_failure_cap"],
        failed * weights["authentication"]["validation_failure_penalty"],
    )
    key_rules = engine.rules.get("key_sizes", {})
    key_name = str(actual.get("leaf_key", "")).lower()
    bits_match = re.search(r"(\d+)\s*$", key_name)
    bits = int(bits_match.group(1)) if bits_match else None
    key_algo = "RSA" if "rsa" in key_name else "ECDSA" if "ec" in key_name else None
    seen: list[tuple[str, str | None]] = [("signature_patterns", classification) for classification in signature_classes]
    if engine.check_on("certificate.key_type") and key_algo:
        # The leaf key counts as the weaker of the key and the chain's signatures.
        key_class = engine.classify_public_key(key_algo)
        charged = weights["authentication"]["signature_algorithm"][weakest] if weakest else 0
        authentication += max(0, weights["authentication"]["signature_algorithm"][key_class] - charged)
        seen.append(("public_key_algorithms", key_class))
    authentication += _class_finding_points(engine, weights["authentication"], seen)
    if engine.check_on("certificate.key_size") and key_algo and bits is not None and key_algo in key_rules:
        rules = key_rules[key_algo]
        if bits < rules.get("minimum_bits", 0):
            authentication += weights["authentication"]["key_size"].get("below_minimum", 0)
        elif bits < rules.get("preferred_bits", bits):
            authentication += min(weights["authentication"]["key_size"].get("below_preferred", 0), weights["authentication"].get("informational_note_cap", 0))
        # The scorer also notes a curve that is not the ISM-preferred one (ISM-0474/0475).
        preferred_curve = rules.get("preferred_curve")
        leaf_curve = actual.get("leaf_curve")
        if preferred_curve and leaf_curve not in (None, "?") and leaf_curve != normalize_group(preferred_curve):
            authentication += min(
                weights["authentication"]["key_size"].get("below_preferred", 0),
                weights["authentication"].get("informational_note_cap", 0),
            )
    allowed_curves = ((engine.rules.get("certificates") or {}).get("leaf") or {}).get("allowed_curves")
    if (
        engine.check_on("certificate.curves")
        and allowed_curves is not None and actual.get("leaf_curve") not in (None, "?")
        and actual["leaf_curve"] not in {normalize_group(curve) for curve in allowed_curves}
    ):
        authentication += weights["authentication"]["classification_curve_violation"]
    not_after = actual.get("leaf_not_after")
    if not_after and not_after != "?":
        try:
            expiry = parsedate_to_datetime(not_after)
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=datetime.UTC)
            outlived = engine.outlived_milestone(expiry) if engine.check_on("certificate.milestones") else None
            if outlived:
                authentication += weights["authentication"]["certificate_outlives"][outlived]["points"]
        except (TypeError, ValueError):
            pass
    if actual.get("chain"):
        authentication += _certificate_points(engine, actual["chain"], weights["authentication"])
    return confidentiality, min(weights["authentication"]["cap"], int(authentication * a_mult))
