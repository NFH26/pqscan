"""Servers the live self-test starts itself, on this machine.

For what no public test server shows and stays up to show: old cipher suites, a small
Diffie-Hellman prime, a certificate for another name. badssl.com showed them all, and dropped so
many connections that a release could not be checked. Each server listens on loopback only, on a
port the system picks, with a key made for the run, and ends with it.
"""
from __future__ import annotations

import asyncio
import contextlib
import datetime
import ipaddress
import os
import secrets
import shutil
import signal
import socket
import ssl
import tempfile
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from types import FrameType

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

HOST = "localhost"

# RFC 3526, group 14, and a safe prime of 1024 bits made for this test.
_DH_2048 = """-----BEGIN DH PARAMETERS-----
MIIBCAKCAQEA///////////JD9qiIWjCNMTGYouA3BzRKQJOCIpnzHQCC76mOxOb
IlFKCHmONATd75UZs806QxswKwpt8l8UN0/hNW1tUcJF5IW1dmJefsb0TELppjft
awv/XLb0Brft7jhr+1qJn6WunyQRfEsf5kkoZlHs5Fs9wgB8uKFjvwWY2kg2HFXT
mmkWP6j9JM9fg2VdI9yjrZYcYvNWIIVSu57VKQdwlpZtZww1Tkq8mATxdGwIyhgh
fDKQXkYuNs474553LBgOhgObJ4Oi7Aeij7XFXfBvTFLJ3ivL9pVYFxg5lUl86pVq
5RXSJhiY+gUQFXKOWoqsqmj//////////wIBAg==
-----END DH PARAMETERS-----
"""
_DH_1024 = """-----BEGIN DH PARAMETERS-----
MIGHAoGBANd3NdWWcg/xGheygRGAzb7gcgSuERBeM+1x4M1SbHfwOuWoL19hxo61
3Vz1D+z+eRecPUfP8gCKOkPXa18vZ5HI39Fn3YZp9DO2hbwSR90DravtnscVLhHM
YDvqQhYJfzfNDP42OohwYsdimrkKKt5BV2NEghVJoGJOncpQSpbvAgEC
-----END DH PARAMETERS-----
"""
_PEM = serialization.Encoding.PEM


class _Certificates:
    """A CA of this run and what it signed, as files in `folder`."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ca = self._sign("PQScan self-test CA", None, self.ca_key, authority=True)
        self.ca_file = str(folder / "ca.pem")
        Path(self.ca_file).write_bytes(self.ca.public_bytes(_PEM))

    def _sign(self, name: str, issuer: x509.Certificate | None, key: rsa.RSAPrivateKey, authority: bool) -> x509.Certificate:
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.datetime.now(datetime.UTC)
        signer = self.ca_key if issuer else key
        builder = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=authority, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False)
            .add_extension(x509.KeyUsage(
                digital_signature=True, key_encipherment=not authority, key_cert_sign=authority, crl_sign=authority,
                content_commitment=False, data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False), critical=True)
        )
        if not authority:
            names: list[x509.GeneralName] = [x509.DNSName(name)]
            if name == HOST:
                names.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
            builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
        return builder.sign(signer, hashes.SHA256())

    def files(self, name: str, self_signed: bool = False) -> tuple[str, str, list[bytes]]:
        """(certificate file, key file, the chain as DER) for a server called `name`."""
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        chain = [self._sign(name, None if self_signed else self.ca, key, authority=False)]
        if not self_signed:
            chain.append(self.ca)
        kind = "self-signed" if self_signed else "signed"
        certificate, private = self.folder / f"{name}.{kind}.pem", self.folder / f"{name}.{kind}.key"
        certificate.write_bytes(b"".join(item.public_bytes(_PEM) for item in chain))
        private.write_bytes(key.private_bytes(_PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return str(certificate), str(private), [item.public_bytes(serialization.Encoding.DER) for item in chain]


def _tls(certificates: _Certificates, name: str = HOST, ciphers: str | None = None, dh: str | None = None,
         self_signed: bool = False) -> Callable[[socket.socket], None]:
    """A real TLS server. With `ciphers`, TLS 1.2 on those suites only."""
    certificate, key, _ = certificates.files(name, self_signed)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if ciphers:
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(f"{ciphers}:@SECLEVEL=0")
    context.load_cert_chain(certificate, key)
    if dh:
        path = certificates.folder / "dh.pem"
        path.write_text(dh, encoding="ascii")
        context.load_dh_params(str(path))

    def serve(connection: socket.socket) -> None:
        with context.wrap_socket(connection, server_side=True) as tls:
            tls.recv(1)

    return serve


def _exactly(connection: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        more = connection.recv(size - len(data))
        if not more:
            raise OSError("closed")
        data += more
    return data


def _first_flight(certificates: _Certificates, suite: int) -> Callable[[socket.socket], None]:
    """A TLS 1.2 server that takes one suite, as far as its first flight, which is all the scan
    reads. OpenSSL has no RC4 and no 3DES suite left, so it cannot be asked to be this server."""
    _, _, chain = certificates.files(HOST)

    def message(kind: int, body: bytes) -> bytes:
        return bytes([kind]) + len(body).to_bytes(3, "big") + body

    listed = b"".join(len(item).to_bytes(3, "big") + item for item in chain)
    flight = (
        message(2, b"\x03\x03" + os.urandom(32) + b"\x00" + suite.to_bytes(2, "big") + b"\x00")
        + message(11, len(listed).to_bytes(3, "big") + listed) + message(14, b"")
    )

    def serve(connection: socket.socket) -> None:
        head = _exactly(connection, 5)
        hello = _exactly(connection, int.from_bytes(head[3:5], "big"))
        # Type, length, version, random, session id, and then the suites.
        at = 4 + 2 + 32
        at += 1 + hello[at]
        listed_suites = hello[at + 2:at + 2 + int.from_bytes(hello[at:at + 2], "big")]
        offered = [int.from_bytes(listed_suites[i:i + 2], "big") for i in range(0, len(listed_suites), 2)]
        if head[0] != 0x16 or hello[4:6] != b"\x03\x03":
            connection.sendall(b"\x15\x03\x03\x00\x02\x02\x46")        # protocol_version
        elif suite not in offered:
            connection.sendall(b"\x15\x03\x03\x00\x02\x02\x28")        # handshake_failure
        else:
            connection.sendall(b"\x16\x03\x03" + len(flight).to_bytes(2, "big") + flight)
            connection.recv(1)

    return serve


# What a self-test case can name as `local`.
KINDS: dict[str, Callable[[_Certificates], Callable[[socket.socket], None]]] = {
    "static_rsa": lambda made: _tls(made, ciphers="AES256-GCM-SHA384"),
    "dh2048": lambda made: _tls(made, ciphers="DHE-RSA-AES256-GCM-SHA384", dh=_DH_2048),
    "dh1024": lambda made: _tls(made, ciphers="DHE-RSA-AES256-GCM-SHA384", dh=_DH_1024),
    "3des": lambda made: _first_flight(made, 0x000A),
    "null": lambda made: _first_flight(made, 0x003B),
    "rc4": lambda made: _first_flight(made, 0x0005),
    "wrong_host": lambda made: _tls(made, name="another-name.example"),
    "self_signed": lambda made: _tls(made, self_signed=True),
}
# Those whose case needs the CA of the run to be trusted: OpenSSL looks at the name of a
# certificate only once it trusts who signed it.
TRUSTED = frozenset({"wrong_host"})


@contextlib.contextmanager
def _woken_by_signals() -> Iterator[None]:
    """Inside the block a signal wakes the event loop at once. Python runs a handler in the main thread
    only, and a signal that another thread takes, or that comes just before the main thread waits for the
    network, does not end that wait: the handler ran when the wait was over, up to `--timeout` later.

    Does nothing without a loop, in another thread, where the wake-up is already in use, and on Windows,
    whose loop does this itself."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if loop is None or os.name == "nt" or threading.current_thread() is not threading.main_thread():
        yield
        return
    woken, wake = socket.socketpair()
    with woken, wake:
        woken.setblocking(False)
        wake.setblocking(False)
        before = signal.set_wakeup_fd(wake.fileno(), warn_on_full_buffer=False)
        if before != -1:
            signal.set_wakeup_fd(before)
            yield
            return
        loop.add_reader(woken, woken.recv, 4096)
        try:
            yield
        finally:
            signal.set_wakeup_fd(-1)
            loop.remove_reader(woken)


class LocalServers:
    """The servers of one self-test run, each started when its case is first run."""

    def __init__(self) -> None:
        # Only the name. The folder is made with the first keys, inside `closed_when_killed`, so a
        # signal at any moment finds either no folder or one whose name is known here. mkdtemp gives
        # the name after it has made the folder, and a signal in between left it behind.
        self.folder = Path(tempfile.gettempdir()) / f"pqscan-selftest-{secrets.token_hex(16)}"
        self._made = False                      # this run made the folder, so this run may delete it
        self._making = False
        self._signal: int | None = None         # one that came while the folder was being made
        self._closed = False
        self._certificates: _Certificates | None = None
        self._ports: dict[str, int] = {}
        self._listeners: list[socket.socket] = []

    def port(self, kind: str) -> int:
        if self._closed:
            raise RuntimeError("the servers of this run are closed")
        if kind not in self._ports:
            if self._certificates is None:
                if not self._made:
                    self._make_folder()
                self._certificates = _Certificates(self.folder)
            serve = KINDS[kind](self._certificates)
            first = socket.create_server(("127.0.0.1", 0))
            port = self._ports[kind] = first.getsockname()[1]
            self._listen(first, serve)
            # localhost is often ::1 first, and Windows takes two seconds to say nothing is there.
            with contextlib.suppress(OSError):
                self._listen(socket.create_server(("::1", port), family=socket.AF_INET6), serve)
        return self._ports[kind]

    def _make_folder(self) -> None:
        """Fails if the name is taken, by a folder or by a link: keys are never written into
        something this run did not make. Whether it did is known only once mkdir is back, so a
        signal that is handled here waits for that."""
        self._making = True
        try:
            self.folder.mkdir(mode=0o700)
            self._made = True
        finally:
            self._making = False
            if self._signal is not None:
                signal.raise_signal(self._signal)

    def _listen(self, listener: socket.socket, serve: Callable[[socket.socket], None]) -> None:
        self._listeners.append(listener)

        def answer(connection: socket.socket) -> None:
            with contextlib.suppress(OSError, IndexError), connection:      # ssl.SSLError is an OSError
                connection.settimeout(30)
                serve(connection)

        def accept() -> None:
            while True:
                try:
                    connection, _ = listener.accept()
                except OSError:
                    return
                threading.Thread(target=answer, args=(connection,), daemon=True).start()

        threading.Thread(target=accept, daemon=True).start()

    @contextlib.contextmanager
    def trusted(self, kind: str) -> Iterator[None]:
        """For a kind in TRUSTED, this process trusts the CA of the run, and no other, inside the
        block. So nothing else may be scanned meanwhile."""
        if kind not in TRUSTED:
            yield
            return
        self.port(kind)
        assert self._certificates is not None
        before = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = self._certificates.ca_file
        try:
            yield
        finally:
            if before is None:
                del os.environ["SSL_CERT_FILE"]
            else:
                os.environ["SSL_CERT_FILE"] = before

    @contextlib.contextmanager
    def closed_when_killed(self) -> Iterator[None]:
        """Closes the servers when the block ends. Until that is done, SIGTERM and SIGHUP remove the
        keys of the run and then end the process as they always do. SIGKILL cannot be caught. Windows
        has no SIGHUP, and what ends a process there does not ask it first, so there and after a
        SIGKILL the folder stays.

        A signal that is ignored, as nohup does with SIGHUP, or that a caller handles is left alone.
        Python sets handlers in the main thread only."""
        def end(number: int, frame: FrameType | None) -> None:
            if self._making:
                self._signal = number
                return
            try:
                self.close()
            finally:
                signal.signal(number, signal.SIG_DFL)
                signal.raise_signal(number)
                # Still here: Linux drops that signal for process 1, which pqc can be in a container.
                os._exit(128 + number)

        mine: list[int] = []
        try:
            if threading.current_thread() is threading.main_thread():
                for name in ("SIGTERM", "SIGHUP"):
                    number = getattr(signal, name, None)
                    if number is not None and signal.getsignal(number) == signal.SIG_DFL:
                        mine.append(number)
                        signal.signal(number, end)
            with _woken_by_signals():
                yield
        finally:
            try:
                self.close()
            finally:
                for number in mine:
                    signal.signal(number, signal.SIG_DFL)

    def close(self) -> None:
        """Can be called again, also by a signal while it runs. Deletes only a folder this run made."""
        self._closed = True
        for listener in self._listeners:
            # On Linux a close does not wake the thread in accept(), and the port stays open until it
            # wakes. A shutdown does both. macOS and Windows refuse it here, and need only the close.
            with contextlib.suppress(OSError):
                listener.shutdown(socket.SHUT_RDWR)
            listener.close()
        if self._made:
            with contextlib.suppress(FileNotFoundError):
                shutil.rmtree(self.folder)
            self._made = False                  # the name is no longer this run's
