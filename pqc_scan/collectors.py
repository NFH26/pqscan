import asyncio
import base64
import logging
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Literal

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from pqc_scan.models import Target
from pqc_scan.netutil import close_quietly, handshake_limit, peer_address, time_limit
from pqc_scan.profile import (
    is_post_quantum,
    suite_key_exchange,
    tls12_fallback_suites,
    tls12_signature_scheme_name,
)
from pqc_scan.safe_primes import is_safe_prime
from pqc_scan.tls_probe import (
    BRAINPOOL_CURVES,
    ECDSA_SUITES,
    FlightResult,
    ProbeResult,
    deep_groups,
    enumerate_groups,
    enumerate_tls12_groups,
    older_versions,
    probe_dhe_modulus,
    probe_encrypt_then_mac,
    probe_legacy_cipher,
    probe_negotiated,
    probe_ocsp_stapling,
    probe_tls12_flight,
    probe_tls_version,
    tls12_curves,
    tls_groups,
)


class RateLimiter:
    def __init__(self, requests_per_second: float = 10.0):
        self.locks: dict[str, asyncio.Lock] = {}
        self.requests_per_second = requests_per_second
        self._rate_lock = asyncio.Lock()
        self._next_request = 0.0

    def get_lock(self, hostname: str) -> asyncio.Lock:
        if hostname not in self.locks:
            self.locks[hostname] = asyncio.Lock()
        return self.locks[hostname]

    async def wait_for_slot(self) -> None:
        if self.requests_per_second <= 0:
            return
        interval = 1.0 / self.requests_per_second
        async with self._rate_lock:
            now = asyncio.get_running_loop().time()
            delay = max(0.0, self._next_request - now)
            self._next_request = max(now, self._next_request) + interval
        if delay:
            await asyncio.sleep(delay)

@dataclass
class HostObservation:
    """Everything observed for ONE host.

    Per-host state lives here and is returned to the caller. It must never be stored on the
    collector: one collector instance serves every host in a concurrent batch, so an attribute
    would leak one host's results onto another whose probe failed earlier.
    """

    pems: list[str] = field(default_factory=list)
    # The IP address of the connection `pems` came from.
    peer: str | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    negotiated_group: str = "unknown"
    validation_failures: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    obsolete_tls_only: bool = False
    max_supported_tls: str | None = None
    supported_groups: list[str] = field(default_factory=list)
    # Set when certificates were read and the connection that validates them did not give an
    # answer: "timed_out" or "failed". Then validation_failures says nothing either way, and
    # an empty list must not be read as a valid certificate.
    validation_not_observed: str | None = None
    # Set when the handshake answered and the probe that reads the key exchange did not:
    # "timed_out" or "no_answer". Then the group is unknown because nothing came back, not
    # because the server named something the scan cannot read.
    key_exchange_not_observed: str | None = None
    # The groups whose capability probe got no answer (TLS 1.3). Not "unsupported": unknown.
    groups_not_observed: list[str] = field(default_factory=list)
    # Those, and the groups whose probe got an answer that could not be read (TLS 1.3).
    groups_unanswered: list[str] = field(default_factory=list)
    tls_signature_scheme: str | None = None
    tls_signature_scheme_status: str | None = None
    tls_signature_scheme_reason: str | None = None
    # The older TLS versions asked about that the server accepted, and those it did not answer.
    older_versions_accepted: list[str] = field(default_factory=list)
    older_versions_not_observed: list[str] = field(default_factory=list)
    # "safe", "not_safe", "bad_generator" or "not_observed", where the server sent a DH prime of its own and the
    # profile asks about it.
    dh_prime_status: str | None = None
    dh_prime_reason: str | None = None
    # The group the server picks for a client that offers it beside today's groups, where the profile
    # names groups that are new to clients (tls.new_client_groups) and the server supports one.
    new_client_group: str | None = None
    new_client_group_not_observed: bool = False


# How the collector writes that the server closed the connection during the strict handshake,
# twice. probes._not_testable reads it back as the row's reason.
CLOSED_DURING_HANDSHAKE = "closed_during_handshake"


def _closed_by_server(error: BaseException) -> bool:
    """Did the server close the connection, as opposed to resetting it? asyncio reports a
    close during the TLS handshake as a ConnectionResetError with no errno; a real reset
    carries ECONNRESET. Some platforms raise SSLEOFError instead."""
    return isinstance(error, ssl.SSLEOFError) or (isinstance(error, ConnectionResetError) and error.errno is None)


def _no_answer(reason: str | None) -> str | None:
    """'timed_out' or 'no_answer' when a probe's reason says the server never answered it.
    None for every other reason: a server that answered, even with an alert, was heard."""
    if reason == "timeout":
        return "timed_out"
    if reason and reason.startswith("connection:"):
        return "no_answer"
    return None




# What validation can say about a certificate. The first six come from the connection that
# validates it; `verify_error` is any other verdict OpenSSL gives; `incomplete_chain` is what
# the scorer says of a lone certificate that does not sign itself. The self-test reads this
# list to know which of its cases need the validating connection to have answered.
VALIDATION_FINDINGS = (
    "untrusted_root", "self_signed", "incomplete_chain_or_unknown_issuer", "expired",
    "not_yet_valid", "hostname_mismatch", "verify_error", "incomplete_chain",
)

# The STARTTLS dialects _perform_starttls actually implements. The port map is checked
# against this list, because the two used to be able to drift: port 3306 advertised
# "starttls:mysql" that no code implemented, so every MySQL target was silently unmeasured.
SUPPORTED_STARTTLS = frozenset({
    "starttls:smtp", "starttls:imap", "starttls:ldap", "starttls:postgres",
    "starttls:ftp", "starttls:pop3",
})


def _suite_code(name: str | None) -> int | None:
    """The codepoint of a cipher suite reported by OpenSSL's name, from OpenSSL's own table
    and from the suites the raw fallback hello can report."""
    if not name:
        return None
    for code, known in tls12_fallback_suites().items():
        if known == name:
            return code
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    except ssl.SSLError:
        return None
    return next((int(item["id"]) & 0xFFFF for item in context.get_ciphers() if item["name"] == name), None)


def _brainpool_curve(flight: FlightResult) -> str | None:
    """The Brainpool curve of the key exchange, or else of the server's certificate."""
    if flight.curve in BRAINPOOL_CURVES:
        return BRAINPOOL_CURVES[flight.curve]
    try:
        key = x509.load_der_x509_certificate(flight.certificates[0]).public_key()
    except Exception:       # a certificate that cannot be read is on no curve known here
        return None
    name = key.curve.name if isinstance(key, ec.EllipticCurvePublicKey) else None
    return name if name in BRAINPOOL_CURVES.values() else None


def _signature_observation(flight: FlightResult) -> tuple[str | None, str, str | None]:
    if flight.status == "supported" and flight.version == "TLSv1.2":
        name = (
            tls12_signature_scheme_name(flight.signature_scheme)
            if flight.signature_scheme is not None
            else None
        )
        if flight.signature_scheme is not None and name is None:
            name = f"number 0x{flight.signature_scheme:04x}"
        return (
            name,
            flight.signature_scheme_status or "not_observed",
            flight.signature_scheme_reason,
        )
    reason = flight.reason or flight.status
    if reason == "timeout":
        return None, "not_observed", "the signature probe timed out"
    if reason.startswith("connection:"):
        return None, "not_observed", "the signature probe got no answer"
    return None, "not_observed", "the server did not answer the signature probe"


class ServiceUnavailable(Exception):
    """The server answered, and told us to go away.

    A 4xx or 5xx greeting - "too many connections", "usage quota exceeded", "service closing"
    - is the server declining to serve us right now. It says nothing about the endpoint's
    cryptography, so it must not be reported as a finding, and it is not a scanner defect
    either. It is a reachability condition, and naming it is the difference between a useful
    message and an IncompleteReadError the operator cannot act on.
    """


class NoTLSOffered(Exception):
    """The service is reachable and speaks its protocol, but will not upgrade to TLS.

    Distinct from a scan error: we measured the endpoint and the answer is that traffic here
    is in the clear. ISM-1139 requires TLS for these services, so it belongs in the findings.
    """


async def _read_greeting(reader: asyncio.StreamReader) -> bytes:
    """Read a multi-line RFC 959 / RFC 5321 greeting up to its final line.

    A continuation line is not always prefixed with the reply code: Rebex's FTP banner
    indents its continuation with spaces. Only a line whose first three bytes are digits
    followed by a space ends the greeting.
    """
    while True:
        line = await reader.readuntil(b"\r\n")
        if len(line) >= 4 and line[:3].isdigit() and line[3:4] == b" ":
            if line[0:1] in (b"4", b"5"):
                raise ServiceUnavailable(line.decode("utf-8", "replace").strip())
            return line

def _pem(der: bytes) -> str:
    """One DER certificate as a PEM block."""
    b64 = base64.b64encode(der).decode("utf-8")
    # The join is hoisted out of the f-string: a backslash inside an f-string expression is
    # a syntax error before Python 3.12, and requiring 3.13 to format a PEM block is not a
    # trade worth making.
    body = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


LEAF_ONLY_NOTE = (
    "certificate chain: only the server's own certificate could be read on this Python; "
    "intermediate certificates were not seen"
)


def _peer_chain(ssl_object: Any) -> tuple[list[bytes], str | None]:
    """The certificates the server sent, leaf first, as DER, and a note if some are missing.

    Python 3.13 has a public call for the chain. Python 3.10 to 3.12 have the same call one
    object down, where it returns certificate objects in place of bytes. The collector used
    to ask only the public one, so on Python 3.11 and 3.12 it collected no certificate at
    all: no key, no signature, no validity check and no authentication score for any TLS
    endpoint, and an expired certificate went unreported.

    If neither call is there, the server's own certificate is still available, and the note
    says the rest of the chain was not seen. A partial chain must not read as a whole one.
    """
    public = getattr(ssl_object, "get_unverified_chain", None)
    if public is not None:
        return [bytes(item) for item in public() or []], None
    inner = getattr(getattr(ssl_object, "_sslobj", None), "get_unverified_chain", None)
    der_encoding = getattr(getattr(ssl, "_ssl", None), "ENCODING_DER", None)
    if inner is not None and der_encoding is not None:
        try:
            return [
                item if isinstance(item, bytes) else item.public_bytes(der_encoding)
                for item in inner() or []
            ], None
        except Exception as error:
            logging.getLogger(__name__).warning("could not read the certificate chain: %s", error)
    leaf = ssl_object.getpeercert(binary_form=True)
    return ([leaf], LEAF_ONLY_NOTE) if leaf else ([], None)


def _weak_cipher_failures(cipher_suite: str | None, error_text: str) -> list[str]:
    """Name the specific weakness so the report says why, not just that it is old."""
    failures: list[str] = []
    if "dh key too small" in error_text or "key too small" in error_text:
        failures.append("weak_dh_parameters")
    name = (cipher_suite or "").upper()
    if "NULL" in name or "EXPORT" in name or "DES40" in name:
        failures.append("null_or_export_cipher")
    elif "RC4" in name:
        failures.append("broken_stream_cipher")
    elif "3DES" in name or "DES_EDE" in name or "DES-CBC3" in name or "_DES_" in name or name.endswith("-DES-CBC-SHA"):
        failures.append("obsolete_cipher")
    return failures

# One prime is tested at a time. Each step of the test holds the interpreter, so several at once
# would stop every other host of the scan for seconds and run their timeouts out.
_PRIME_TESTS = ThreadPoolExecutor(max_workers=1, thread_name_prefix="safe-prime")


class NativeTLSCollector:
    def __init__(self, timeout: float = 10.0, no_pq_probe: bool = False, verbose: bool = False,
                 groups: list[str] | None = None, signature_scheme_check: bool = False,
                 approved_versions: list[str] | None = None, safe_prime_check: bool = False,
                 new_client_groups: list[str] | None = None):
        self.timeout = timeout
        self.no_pq_probe = no_pq_probe
        self.verbose = verbose
        self.signature_scheme_check = signature_scheme_check
        # The versions the profile approves, for the check that asks about every older one.
        # None means the check is off and nothing is asked.
        self.approved_versions = approved_versions
        self.safe_prime_check = safe_prime_check
        # Groups the profile's advice asks for and today's browsers do not offer.
        self.new_client_groups = list(new_client_groups or [])
        # The groups the capability probe tries: the ones the rule profile has a position
        # on. A group no profile in use classifies is not offered, so adding a codepoint for
        # one standard cannot change what a scan under another standard sends.
        self.groups = list(tls_groups()) if groups is None else list(groups)
        self.pq_groups = [group for group in self.groups if is_post_quantum(group)]

    async def encrypt_then_mac(
        self, target: Target, cipher_suite: str | None, timeout: float | None = None, code: int | None = None
    ) -> bool | None:
        """Does the server use encrypt-then-MAC (RFC 7366) with this CBC suite? None when the
        question could not be put. One more connection, made only for a profile that has the
        rule: for the CBC suite a server chose below TLS 1.3, and with --deep for each CBC suite
        it accepts that the profile lists. `timeout`, when given, is the most it may wait, and
        `code`, when given, is the suite's codepoint: --deep knows it from its own list."""
        code = _suite_code(cipher_suite) if code is None else code
        wait = self.timeout if timeout is None else min(self.timeout, timeout)
        if code is None or wait <= 0:
            return None
        result = await probe_encrypt_then_mac(
            target.hostname, target.port, code, wait, target.protocol, self._perform_starttls,
            profile_groups=self.groups,
        )
        return result.accepted

    async def dhe_group(self, target: Target, timeout: float | None = None) -> str | None:
        """The DH modulus a server's DHE suites use, as "dhe-<bits>", for --deep: one
        connection that offers DHE suites only and reads the prime. None when it was not read
        or there was no time left. `timeout`, when given, is the most it may wait."""
        return (await self.accepted_dhe(target, timeout)).group or None

    async def accepted_dhe(self, target: Target, timeout: float | None = None) -> ProbeResult:
        """What dhe_group reads, with the prime and the generator."""
        wait = self.timeout if timeout is None else min(self.timeout, timeout)
        if wait <= 0:
            return ProbeResult(None, "not_testable", "timeout")
        # Every classical TLS 1.2 group, as the --deep hello offers: the profile's own list can
        # stop short of ffdhe4096, and a server that knows RFC 7919 would then refuse DHE. The
        # size read is still judged by the profile's minimum.
        try:
            return await probe_dhe_modulus(
                target.hostname, target.port, wait, target.protocol, self._perform_starttls,
                profile_groups=self.groups, group_codes=deep_groups(),
            )
        except (ServiceUnavailable, NoTLSOffered) as error:
            # A service that declines STARTTLS this time was measured before: only this is unread.
            return ProbeResult(None, "not_testable", str(error))

    async def tls12_groups(
        self, target: Target, picked: str | None, accepted_suites: list[str], certificate_curve: str | None,
        timeout: float,
    ) -> tuple[list[str], list[str]]:
        """(accepted, unanswered): the curves of the profile that the server takes on TLS 1.2,
        for --deep. `picked`, the curve it is already known to use there, is not asked about."""
        return await enumerate_tls12_groups(
            target.hostname, target.port, [name for name in tls12_curves(self.groups) if name != picked],
            self.timeout, target.protocol, self._perform_starttls, deadline=timeout,
            accepted_suites=accepted_suites, certificate_curve=certificate_curve,
        )

    async def staples_ocsp(self, target: Target, accepted_suites: list[str], timeout: float) -> bool | None:
        """Does the server staple an OCSP response on TLS 1.2? For --deep. None when it did not say."""
        result = await probe_ocsp_stapling(
            target.hostname, target.port, accepted_suites, min(self.timeout, timeout), target.protocol,
            self._perform_starttls,
        )
        return result.accepted

    async def accepts_version(self, target: Target, version: str) -> bool | None:
        """Does the server accept this TLS version from a client with nothing newer? None when
        the question got no answer."""
        result = await probe_tls_version(
            target.hostname, target.port, version, self.timeout, target.protocol, self._perform_starttls,
            profile_groups=self.groups,
        )
        return result.accepted

    async def judge_prime(
        self, modulus: ProbeResult, timeout: float | None = None,
    ) -> tuple[str | None, str | None]:
        """(status, reason) for the prime and the generator a DHE server sent. Nothing when the
        profile does not ask.

        With a safe prime p every generator but 0, 1 and p - 1 has a large order, (p - 1) / 2 or
        p - 1. Those three are of no use with any prime, so they count whether or not the prime
        could be judged; a prime that is not safe is the worse of the two and is named instead.
        """
        status, reason = await self._judge_prime(modulus, timeout)
        if status in (None, "not_safe") or modulus.dh_prime is None:
            return status, reason
        if modulus.dh_generator is None:
            return "not_observed", reason or "the server's generator was not read"
        if modulus.dh_generator % modulus.dh_prime in (0, 1, modulus.dh_prime - 1):
            return "bad_generator", None
        return status, reason

    async def _judge_prime(self, modulus: ProbeResult, timeout: float | None = None) -> tuple[str | None, str | None]:
        """(status, reason) for the prime alone. In a thread, so a large prime does not hold up the other hosts of the scan, and for
        no longer than one probe may take: after that the prime is not observed."""
        if not self.safe_prime_check:
            return None, None
        if modulus.dh_prime is None:
            return "not_observed", "the server's prime was not read"
        wait = self.timeout if timeout is None else min(self.timeout, timeout)
        if wait <= 0:
            return "not_observed", "there was no time left to test the prime"
        stop = threading.Event()
        try:
            async with asyncio.timeout(wait):
                safe = await asyncio.get_running_loop().run_in_executor(
                    _PRIME_TESTS, is_safe_prime, modulus.dh_prime, stop)
        except TimeoutError:
            return "not_observed", f"the test of a {modulus.dh_prime.bit_length()}-bit prime did not end in {wait:.3g}s"
        finally:
            # Here too when the host's time is up: this coroutine is cancelled, its thread is not.
            stop.set()
        if safe is None:
            return "not_observed", f"a {modulus.dh_prime.bit_length()}-bit prime of no known group is too big to test"
        return ("safe" if safe else "not_safe"), None

    def _debug_phase(self, phase: str, started: float) -> None:
        if self.verbose:
            logging.getLogger(__name__).debug(
                "%s phase=%s elapsed=%.3fs", self.__class__.__name__, phase, time.perf_counter() - started
            )

    async def _perform_starttls(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, protocol: str) -> None:
        if protocol == "starttls:smtp":
            await reader.readuntil(b"\r\n")
            writer.write(b"EHLO pqc-scanner.local\r\n")
            await writer.drain()
            await _read_greeting(reader)
            writer.write(b"STARTTLS\r\n")
            await writer.drain()
            await reader.readuntil(b"\r\n")
        elif protocol == "starttls:imap":
            greeting = await reader.readuntil(b"\r\n")
            if self.verbose:
                logging.getLogger(__name__).debug("IMAP << %r", greeting)
            if not greeting.startswith(b"*"):
                raise ValueError("IMAP greeting was not received")
            if self.verbose:
                logging.getLogger(__name__).debug("IMAP >> %r", b"a1 STARTTLS\r\n")
            writer.write(b"a1 STARTTLS\r\n")
            await writer.drain()
            response = await reader.readuntil(b"\r\n")
            if self.verbose:
                logging.getLogger(__name__).debug("IMAP << %r", response)
            if not response.lower().startswith(b"a1 ok"):
                raise ValueError("IMAP STARTTLS was rejected")
        elif protocol == "starttls:ldap":
            writer.write(b"\x30\x1d\x02\x01\x01\x77\x18\x80\x16\x31.3.6.1.4.1.1466.20037")
            await writer.drain()
            response = await reader.read(4096)
            if not response or b"\x0a\x01\x00" not in response:
                raise ValueError("LDAP STARTTLS was rejected")
        elif protocol == "starttls:postgres":
            writer.write(b"\x00\x00\x00\x08\x04\xd2\x16/")
            await writer.drain()
            response = await reader.readexactly(1)
            if response != b"S":
                raise ValueError("PostgreSQL STARTTLS was rejected")
        elif protocol == "starttls:ftp":
            await _read_greeting(reader)
            writer.write(b"AUTH TLS\r\n")
            await writer.drain()
            response = await reader.readuntil(b"\r\n")
            if not response.startswith(b"234"):
                # The server answered, it just will not upgrade. That is a plaintext service,
                # which is a finding in its own right rather than a scan failure.
                raise NoTLSOffered(f"FTP server refused AUTH TLS: {response.decode(errors='replace').strip()}")
        elif protocol == "starttls:pop3":
            await reader.readuntil(b"\r\n")
            writer.write(b"STLS\r\n")
            await writer.drain()
            response = await reader.readuntil(b"\r\n")
            if not response.upper().startswith(b"+OK"):
                raise ValueError("POP3 STARTTLS was rejected")
        else:
            raise ValueError(f"unsupported_protocol: {protocol}")

    def _legacy_tls_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        # ALL:COMPLEMENTOFALL reaches eNULL and aNULL; DEFAULT deliberately excludes them,
        # which is why a NULL-cipher host could not be measured at all.
        context.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.minimum_version = ssl.TLSVersion.TLSv1
        return context

    async def collect_tls(self, target: Target) -> HostObservation:
        der_certs: list[bytes] = []
        pems: list[str] = []
        peer: str | None = None
        errors: list[str] = []
        validation_failures: list[str] = []
        tls_version, cipher_suite, max_supported_tls = None, None, None
        negotiated_group = "unknown"
        obsolete_tls_only = False
        supported_groups: list[str] = []
        # Set when the server was reached by a ClientHello built here: the one suite the
        # certificate check has to offer to get the same answer from the server.
        verify_ciphers: str | None = None
        verify_curve: str | None = None
        validation_not_observed: str | None = None
        key_exchange_not_observed: str | None = None
        groups_not_observed: list[str] = []
        groups_unanswered: list[str] = []
        tls_signature_scheme: str | None = None
        tls_signature_scheme_status: str | None = None
        tls_signature_scheme_reason: str | None = None
        older_accepted: list[str] = []
        older_not_observed: list[str] = []
        dh_prime_status: str | None = None
        dh_prime_reason: str | None = None
        new_client_group: str | None = None
        new_client_group_not_observed = False
        signature_flight: FlightResult | None = None
        phase_name = "TLS connection"

        def observation() -> HostObservation:
            return HostObservation(
                pems=pems, peer=peer, tls_version=tls_version, cipher_suite=cipher_suite,
                negotiated_group=negotiated_group, validation_failures=validation_failures,
                errors=errors, obsolete_tls_only=obsolete_tls_only,
                max_supported_tls=max_supported_tls, supported_groups=supported_groups,
                validation_not_observed=validation_not_observed,
                key_exchange_not_observed=key_exchange_not_observed,
                groups_not_observed=groups_not_observed,
                groups_unanswered=groups_unanswered,
                tls_signature_scheme=tls_signature_scheme,
                tls_signature_scheme_status=tls_signature_scheme_status,
                tls_signature_scheme_reason=tls_signature_scheme_reason,
                older_versions_accepted=older_accepted,
                older_versions_not_observed=older_not_observed,
                dh_prime_status=dh_prime_status, dh_prime_reason=dh_prime_reason,
                new_client_group=new_client_group,
                new_client_group_not_observed=new_client_group_not_observed,
            )

        if target.protocol and target.protocol.startswith("starttls:") and target.protocol not in SUPPORTED_STARTTLS:
            errors.append(f"unsupported_protocol: {target.protocol}")
            return observation()

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        # Closed in the finally below rather than on each exit path. Every branch used to
        # close it for itself, and the branches that did not - an SSLError from start_tls, a
        # failure in the certificate loop or in group enumeration - leaked the socket until
        # garbage collection. Those are precisely the weak-crypto hosts this tool exists to
        # find, so a scan of a legacy estate ran out of file descriptors.
        writer: asyncio.StreamWriter | None = None
        try:
            # A server that closes the connection during the handshake is asked once more. If
            # it closes it again, that is the row's reason: written, not guessed. A reset is
            # not a close: it goes on to the handling below, as before.
            for attempt in (1, 2):
                # Each phase below has its own timeout; there is intentionally no shared budget.
                phase_name = "TCP connect"
                phase_started = time.perf_counter()
                try:
                    async with time_limit(self.timeout):
                        reader, writer = await asyncio.open_connection(target.hostname, target.port)
                except TimeoutError:
                    errors.append(f"timed out after {self.timeout}s during TCP connect")
                    return observation()
                self._debug_phase("tcp_connect", phase_started)
                if writer is None:  # open_connection returns a writer or raises; this is belt and braces.
                    errors.append("tcp connect returned no connection")
                    return observation()
                peer = peer_address(writer)
                if target.protocol and target.protocol.startswith("starttls:"):
                    phase_name = "STARTTLS negotiation"
                    phase_started = time.perf_counter()
                    try:
                        async with time_limit(self.timeout):
                            await self._perform_starttls(reader, writer, target.protocol)
                    except TimeoutError:
                        errors.append(f"timed out after {self.timeout}s during STARTTLS negotiation")
                        return observation()
                    phase_name = "TLS handshake"
                    phase_started = time.perf_counter()
                try:
                    async with time_limit(self.timeout):
                        await writer.start_tls(
                            ctx, server_hostname=target.hostname, ssl_handshake_timeout=handshake_limit(self.timeout),
                        )
                except TimeoutError:
                    errors.append(f"timed out after {self.timeout}s during TLS handshake")
                    return observation()
                except (ConnectionResetError, ssl.SSLEOFError) as closed:
                    if not _closed_by_server(closed):
                        raise
                    await close_quietly(writer)
                    writer = None
                    if attempt == 1:
                        continue
                    errors.append(f"{CLOSED_DURING_HANDSHAKE}: the server closed the connection during the handshake")
                    return observation()
                break
            if writer is None:
                errors.append("tcp connect returned no connection")
                return observation()
            self._debug_phase("tls_handshake", phase_started)

            ssl_obj = writer.get_extra_info('ssl_object')
            tls_version = ssl_obj.version()
            cipher_info = ssl_obj.cipher()
            if cipher_info:
                cipher_suite = cipher_info[0]

            phase_name = "certificate chain extraction"
            phase_started = time.perf_counter()
            der_certs, chain_note = _peer_chain(ssl_obj)
            if chain_note:
                errors.append(chain_note)
            pems.extend(_pem(der) for der in der_certs)
            self._debug_phase("certificate_chain_extraction", phase_started)

            # Only TLS 1.3 can negotiate any of these groups, so enumerating them against
            # a TLS 1.2 server is 17 pointless connections per host. Skipping them cuts the
            # load enough to stop small servers rate-limiting us and reporting false timeouts.
            if tls_version == "TLSv1.3":
                capability_results = await enumerate_groups(
                    target.hostname, target.port, self.timeout, target.protocol, self._perform_starttls,
                    groups=self.groups,
                )
            else:
                capability_results = []
            supported_groups = [
                result.group for result in capability_results
                if result.status == "supported" and result.group
            ]
            groups_not_observed = [
                result.group for result in capability_results
                if result.status == "not_testable" and result.group and _no_answer(result.reason)
            ]
            groups_unanswered = [
                result.group for result in capability_results if result.status == "not_testable" and result.group
            ]

            phase_name = "native group probe"
            phase_started = time.perf_counter()
            probe = await probe_negotiated(
                target.hostname, target.port, self.timeout, target.protocol, self._perform_starttls,
                profile_groups=self.groups, chose_tls12=tls_version == "TLSv1.2",
            )
            negotiated_group = probe.group or "unknown"
            if probe.status == "not_testable":
                errors.append(f"native_group_probe:{probe.reason or 'not_testable'}")
            if negotiated_group == "unknown":
                key_exchange_not_observed = _no_answer(probe.reason)
            self._debug_phase("native_group_probe", phase_started)

            # A server that puts a new hybrid first still gives today's clients a classical group,
            # because they do not offer the hybrid. That looks the same as a server that prefers the
            # classical one, so it is asked what it picks for a client that offers both.
            new_groups = [group for group in self.new_client_groups if group in supported_groups]
            if new_groups and negotiated_group != "unknown" and not is_post_quantum(negotiated_group):
                phase_name = "new client group probe"
                phase_started = time.perf_counter()
                choice = await probe_negotiated(
                    target.hostname, target.port, self.timeout, target.protocol, self._perform_starttls,
                    profile_groups=self.groups, also_offer=new_groups,
                )
                new_client_group = choice.group
                new_client_group_not_observed = choice.group is None
                self._debug_phase("new_client_group_probe", phase_started)

            # Below TLS 1.3 a server on finite-field DHE names no group: it sends its own
            # prime. The probe above offers ECDHE only, so it learns nothing from such a
            # server, and the host used to be reported as not measured. Its modulus is on
            # the wire, so read it. (RSA key transport needs no measurement; the probe
            # layer names that from the suite.)
            named = suite_key_exchange(cipher_suite, tls_version)
            if negotiated_group == "unknown" and named and named[0] == "dhe":
                phase_name = "native DHE modulus probe"
                phase_started = time.perf_counter()
                modulus = await probe_dhe_modulus(
                    target.hostname, target.port, self.timeout, target.protocol, self._perform_starttls,
                    profile_groups=self.groups,
                )
                dh_prime_status, dh_prime_reason = await self.judge_prime(modulus)
                # On a DHE server the probe above was bound to learn nothing. This one
                # decides whether the key exchange was heard.
                if modulus.group:
                    negotiated_group = modulus.group
                    key_exchange_not_observed = None
                else:
                    errors.append(f"native_dhe_modulus_probe:{modulus.reason or modulus.status}")
                    key_exchange_not_observed = _no_answer(modulus.reason)
                self._debug_phase("native_dhe_modulus_probe", phase_started)

        except ServiceUnavailable as e:
            errors.append(f"service_unavailable: {e}")

        except NoTLSOffered as e:
            # Measured, not failed: the service answered and declined to encrypt. Recording
            # it as a validation failure puts it in the report where it belongs instead of
            # in the errors list where operators treat it as a scanner problem.
            validation_failures.append("no_tls_offered")
            errors.append(str(e))

        except Exception as e:
            err_str = str(e).lower()
            # Anything the strict context refused is worth one permissive retry. Hosts that
            # only speak weak crypto are the ones a readiness report most needs to name, so
            # "could not measure" is the wrong answer for them.
            weak_signals = (
                "handshake failure", "protocol version", "sslv3", "dh key too small",
                "no cipher", "unsupported protocol", "wrong signature", "excessive message size",
                "key too small", "unsafe legacy",
            )
            # A handshake failure alert usually means "nothing you offered". What was offered
            # depends on how Python was built, so before calling the server obsolete, ask it
            # again with the suites other builds offer. A TLS 1.2 server on RSA key
            # transport is the case: reached normally by a Python on OpenSSL's cipher list,
            # refused by one on Python's own list, and so given two different bands.
            reached = None
            unheard: str | None = None
            if tls_version is None and "handshake failure" in err_str:
                reached, unheard, signature_flight = await self._reach_by_raw_hello(target)
            if reached is not None:
                tls_version = "TLSv1.2"
                cipher_suite, reached_pems = reached
                verify_ciphers = cipher_suite
                pems.extend(reached_pems)
                # The certificates came over this connection, and the name may have led it elsewhere.
                if signature_flight is not None:
                    peer = signature_flight.peer
                    if signature_flight.curve is not None:
                        names = {**{code: name for name, code in tls_groups().items()}, **BRAINPOOL_CURVES}
                        negotiated_group = names.get(signature_flight.curve, "unknown")
                        verify_curve = _brainpool_curve(signature_flight)
            elif unheard:
                # The raw hello got no answer, so nothing was learned about the server. The
                # permissive fallback is not asked then: it reached a TLS 1.2 server on RSA key
                # transport and called it "obsolete TLS only", band 0, when a reset had only
                # cut the hello that would have read it as it is (static-rsa.badssl.com, live
                # self-test, 16 Dec). The row is not reached, which is what happened.
                if unheard == "timed_out":
                    errors.append(f"timed out after {self.timeout}s during the raw TLS 1.2 hello")
                else:
                    errors.append(f"ConnectionResetError: the raw TLS 1.2 hello got no answer ({unheard})")
            elif any(signal in err_str for signal in weak_signals):
                fallback_writer = None
                try:
                    fb_ctx = self._legacy_tls_context()
                    async with time_limit(self.timeout):
                        _, fallback_writer = await asyncio.open_connection(
                            target.hostname, target.port, ssl=fb_ctx, server_hostname=target.hostname,
                            ssl_handshake_timeout=handshake_limit(self.timeout),
                        )
                    ssl_object = fallback_writer.get_extra_info("ssl_object")
                    if ssl_object is None:
                        raise ValueError("legacy TLS fallback produced no SSL object")
                    max_supported_tls = ssl_object.version()
                    obsolete_tls_only = True
                    weak_cipher = (ssl_object.cipher() or ("unknown",))[0]
                    cipher_suite = cipher_suite or weak_cipher
                    # A DHE server reached this way is usually here because its prime is
                    # too small for the strict handshake. The size is on the wire, so the
                    # report names it instead of showing the key exchange as unknown.
                    named = suite_key_exchange(cipher_suite, max_supported_tls)
                    if named and named[0] == "dhe":
                        modulus = await probe_dhe_modulus(
                            target.hostname, target.port, self.timeout, target.protocol, self._perform_starttls,
                            profile_groups=self.groups,
                        )
                        dh_prime_status, dh_prime_reason = await self.judge_prime(modulus)
                        if modulus.group:
                            negotiated_group = modulus.group
                except TimeoutError:
                    errors.append(f"timed out after {self.timeout}s during legacy TLS fallback")
                except Exception as fb_e:
                    if isinstance(fb_e, OSError) and not isinstance(fb_e, ssl.SSLError) and not _closed_by_server(fb_e):
                        # A reset or a refused connection: the permissive handshake got no
                        # answer, and nothing was learned. The weak-suite probe below used to
                        # be asked then, and its narrower answer became the verdict.
                        errors.append(f"ConnectionResetError: the permissive handshake got no answer ({fb_e})")
                    else:
                        # Refused: an alert, or a close right after the hello, which is how
                        # some servers refuse. OpenSSL 3.5 has no 3DES, RC4, NULL or EXPORT
                        # suites left in its TLS cipher list, so a host that only speaks those
                        # cannot be reached through ssl.SSLContext at all. Build the
                        # ClientHello ourselves and read the server's choice out of the
                        # ServerHello instead of giving up.
                        raw = await probe_legacy_cipher(
                            target.hostname, target.port, timeout=self.timeout,
                            protocol=target.protocol, starttls_prelude=self._perform_starttls,
                        )
                        silence = _no_answer(raw.reason) if raw.status == "not_testable" else None
                        if raw.status == "supported" and raw.cipher_suite:
                            max_supported_tls = raw.version
                            obsolete_tls_only = True
                            cipher_suite = cipher_suite or raw.cipher_suite
                        elif silence == "timed_out":
                            errors.append(f"timed out after {self.timeout}s during the weak-suite probe")
                        elif silence:
                            errors.append(f"ConnectionResetError: the weak-suite probe got no answer ({raw.reason})")
                        else:
                            errors.append(f"Obsolete TLS probe failed: {fb_e}")
                finally:
                    await close_quietly(fallback_writer)

            if obsolete_tls_only:
                for failure in _weak_cipher_failures(cipher_suite, err_str):
                    if failure not in validation_failures:
                        validation_failures.append(failure)

            if not obsolete_tls_only and reached is None:
                if isinstance(e, asyncio.TimeoutError):
                    errors.append(f"timed out after {self.timeout}s during {phase_name}")
                else:
                    errors.append(f"{type(e).__name__}: {str(e) or 'TLS connection failed'}")

        finally:
            await close_quietly(writer)

        if not obsolete_tls_only and pems:
            strict_ctx = ssl.create_default_context()
            default_cafile = ssl.get_default_verify_paths().cafile
            if default_cafile:
                strict_ctx.load_verify_locations(cafile=default_cafile)
            strict_ctx.check_hostname = True
            strict_ctx.verify_mode = ssl.CERT_REQUIRED
            sw: asyncio.StreamWriter | None = None
            try:
                if verify_ciphers:
                    # Same library, same rules for the chain; only the suite on offer differs,
                    # because this build's own list has none the server accepts.
                    strict_ctx.set_ciphers(verify_ciphers)
                if verify_curve:
                    # The ssl module can offer one curve only, so a server that has this one for its
                    # certificate and not for the key exchange refuses: then nothing was observed.
                    strict_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                    strict_ctx.set_ecdh_curve(verify_curve)
                phase_started = time.perf_counter()
                async with time_limit(self.timeout):
                    sr, sw = await asyncio.open_connection(target.hostname, target.port)
                if target.protocol and target.protocol.startswith("starttls:"):
                    async with time_limit(self.timeout):
                        await self._perform_starttls(sr, sw, target.protocol)
                async with time_limit(self.timeout):
                    await sw.start_tls(
                        strict_ctx, server_hostname=target.hostname, ssl_handshake_timeout=handshake_limit(self.timeout),
                    )
                # start_tls returning IS the verification result. Teardown is not part of the
                # answer: servers that send a session ticket after close_notify (Gmail and
                # Microsoft 365 both do) made wait_closed raise, and a perfectly valid
                # certificate was reported to the operator as a scary strict_verify_error.
                self._debug_phase("strict_verify", phase_started)
            except ssl.SSLCertVerificationError as e:
                reason = str(e).lower()
                if "self-signed certificate in certificate chain" in reason:
                    validation_failures.append("untrusted_root")
                elif "self-signed certificate" in reason:
                    validation_failures.append("self_signed")
                elif "unable to get local issuer certificate" in reason:
                    validation_failures.append("incomplete_chain_or_unknown_issuer")
                elif "expired" in reason:
                    validation_failures.append("expired")
                elif "not yet valid" in reason:
                    validation_failures.append("not_yet_valid")
                elif "hostname mismatch" in reason:
                    validation_failures.append("hostname_mismatch")
                else:
                    validation_failures.append(f"verify_error:{e!s}")
            except TimeoutError:
                errors.append(f"timed out after {self.timeout}s during strict certificate verification")
                # No verdict on the certificate. Saying nothing here read as "valid".
                validation_not_observed = "timed_out"
            except Exception as e:
                logging.getLogger(__name__).warning("strict certificate verification failed: %s", e)
                errors.append(f"strict_verify_error:{e or 'unknown error'}")
                # A reset, a refused connection or a handshake that broke for another reason:
                # the certificate was not judged, which is not the same as judged valid.
                validation_not_observed = "failed"
            finally:
                await close_quietly(sw)

        if self.signature_scheme_check:
            signature_version = tls_version or max_supported_tls
            if (
                signature_flight and signature_flight.status == "supported"
                and signature_flight.version == "TLSv1.2"
            ):
                (
                    tls_signature_scheme,
                    tls_signature_scheme_status,
                    tls_signature_scheme_reason,
                ) = _signature_observation(signature_flight)
            elif signature_version == "TLSv1.2":
                exchange = suite_key_exchange(cipher_suite, signature_version)
                if exchange and exchange[0] not in ("ecdhe", "dhe"):
                    tls_signature_scheme_status = "not_applicable"
                    tls_signature_scheme_reason = "the selected suite has no signed ServerKeyExchange"
                else:
                    suites = tls12_fallback_suites()
                    selected_suite = _suite_code(cipher_suite)
                    offered = [selected_suite] if selected_suite is not None else [
                        code for code, name in suites.items()
                        if exchange is None
                        or (
                            (candidate := suite_key_exchange(name, signature_version))
                            and candidate[0] == exchange[0]
                        )
                    ]
                    if not offered:
                        tls_signature_scheme_status = "not_observed"
                        tls_signature_scheme_reason = "the signature probe had no compatible suite to offer"
                    else:
                        try:
                            signature_flight = await probe_tls12_flight(
                                target.hostname, target.port, offered, self.timeout, target.protocol,
                                self._perform_starttls, collect_signature=True,
                                signature_kind=exchange[0] if exchange else None,
                                profile_groups=self.groups,
                            )
                        except ServiceUnavailable:
                            tls_signature_scheme_status = "not_observed"
                            tls_signature_scheme_reason = "the service declined the signature probe"
                        else:
                            (
                                tls_signature_scheme,
                                tls_signature_scheme_status,
                                tls_signature_scheme_reason,
                            ) = _signature_observation(signature_flight)

        # Last, so the extra connections cannot disturb anything measured above. Together, so
        # versions a firewall drops in silence cost the host about one timeout and not four.
        if self.approved_versions is not None:
            asked = older_versions(tls_version, self.approved_versions)
            answers = await asyncio.gather(*(self.accepts_version(target, version) for version in asked))
            older_accepted = [version for version, answer in zip(asked, answers, strict=True) if answer]
            older_not_observed = [version for version, answer in zip(asked, answers, strict=True) if answer is None]

        return observation()

    async def _reach_by_raw_hello(
        self, target: Target,
    ) -> tuple[tuple[str, list[str]] | None, str | None, FlightResult]:
        """Reach a TLS 1.2 server the normal handshake could not: ((suite, certificates), None).

        Offers the suites in common.yaml's tls12_fallback_suites, in the order OpenSSL would,
        so the server chooses as it would for a client on OpenSSL's list. The answer is used
        only when it is complete without further measurement: TLS 1.2, a certificate chain,
        and a suite that settles the key exchange by itself (RSA key transport), or a key exchange
        or certificate on a Brainpool curve. OpenSSL offers none of those curves on TLS 1.2, so
        that is why the normal handshake was refused.

        Otherwise (None, why): why is "timed_out" or the connection error when the hello got
        no answer, and None when the server answered with something else. Only then does the
        caller carry on down the ladder: a hello with no answer learned nothing.
        """
        # In OpenSSL's order, so a server that follows the client picks what it would for OpenSSL.
        suites = {**ECDSA_SUITES, **tls12_fallback_suites()}
        flight = await probe_tls12_flight(
            target.hostname, target.port, list(suites), self.timeout, target.protocol, self._perform_starttls,
            collect_signature=self.signature_scheme_check,
            profile_groups=self.groups, brainpool=True,
        )
        if flight.status == "not_testable":
            silence = _no_answer(flight.reason)
            if silence:
                return (
                    None,
                    "timed_out" if silence == "timed_out" else (flight.reason or "").removeprefix("connection:"),
                    flight,
                )
        if flight.status != "supported" or flight.version != "TLSv1.2" or flight.suite is None:
            return None, None, flight
        if not flight.certificates:
            return None, None, flight
        name = suites[flight.suite]
        settled = suite_key_exchange(name, flight.version)
        if not (settled and settled[1]) and not (flight.curve is not None and _brainpool_curve(flight)):
            return None, None, flight
        return (name, [_pem(der) for der in flight.certificates]), None, flight

    async def probe_pq_groups(
        self,
        target: Target,
        tls_version: str | None,
        already_negotiated: str,
        supported_groups: list[str] | None = None,
    ) -> tuple[list[str], Literal["supported", "not_supported", "not_determinable"], list[str]]:
        """Return (pq groups supported, status, probe errors) for ONE host.

        Stateless by design: the caller passes the capability results collected for this host
        and receives this host's errors back. Nothing is stored on the collector.
        """
        probe_errors: list[str] = []
        if self.no_pq_probe:
            return [], "not_determinable", probe_errors
        # Version is decisive on its own. Post-quantum key exchange only exists in TLS 1.3,
        # so a host that tops out below it is definitively "no PQ" even when the handshake
        # was too weak to name a group. Reporting those as "not measured" hid the hosts that
        # most need the work.
        if tls_version and tls_version not in ("TLSv1.3",):
            return [], "not_supported", probe_errors
        if not tls_version or already_negotiated == "unknown":
            return [], "not_determinable", probe_errors

        if already_negotiated in self.pq_groups:
            return [already_negotiated], "supported", probe_errors

        if supported_groups is None:
            results = await enumerate_groups(
                target.hostname, target.port, self.timeout, target.protocol, self._perform_starttls,
                groups=self.groups,
            )
            error_counts: dict[str, int] = {}
            supported = []
            for result in results:
                if result.group in self.pq_groups and result.status == "supported":
                    supported.append(result.group)
                if result.status == "not_testable":
                    reason = f"PQ group probe {result.reason or 'not_testable'}"
                    error_counts[reason] = error_counts.get(reason, 0) + 1
            probe_errors = [
                f"{reason} (x{count})" if count > 1 else reason
                for reason, count in error_counts.items()
            ]
        else:
            supported = [group for group in supported_groups if group in self.pq_groups]

        if supported:
            return supported, "supported", probe_errors
        return [], "not_supported", probe_errors
