"""A real TLS server on 127.0.0.1 for tests. Nothing leaves the machine.

A blocking server on threads, not asyncio's: when a handshake fails, asyncio's server drops
the connection without sending the alert, and real servers send it. OpenSSL writing straight
to the socket does what they do.
"""
import asyncio
import contextlib
import datetime
import socket
import ssl
import struct
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, rsa
from cryptography.x509.oid import NameOID


def make_identity(folder: Path, key=None) -> tuple[str, str]:
    """A self-signed certificate for 127.0.0.1 and its key, RSA if none is given, written to `folder`."""
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, None if isinstance(key, ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey) else hashes.SHA256())
    )
    (folder / "cert.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    return str(folder / "cert.pem"), str(folder / "key.pem")


class LocalServer:
    def __init__(self, context: ssl.SSLContext) -> None:
        self.context = context
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection: socket.socket) -> None:
        connection.settimeout(10)
        with (
            contextlib.suppress(ssl.SSLError, OSError),
            connection,
            self.context.wrap_socket(connection, server_side=True) as tls,
        ):
            tls.recv(1)

    def close(self) -> None:
        self.listener.close()


def against(context: ssl.SSLContext, action):
    """Run `action(port)` against a server with this context, and return what it returns."""
    server = LocalServer(context)
    try:
        return asyncio.run(asyncio.wait_for(action(server.port), 60))
    finally:
        server.close()


def server_hello(suite: int) -> bytes:
    """A TLS 1.2 ServerHello record choosing `suite`: version, random, no session id, no
    compression, no extensions."""
    body = b"\x03\x03" + bytes(32) + b"\x00" + suite.to_bytes(2, "big") + b"\x00"
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake


class ScriptedServer:
    """A TCP server on 127.0.0.1 that misbehaves on cue, one step per connection, in order.
    The last step repeats.

        "alert"   read the hello, answer with a fatal handshake_failure alert
        "reset"   read the hello, then reset the connection
        "close"   read the hello, then close the connection cleanly
        "silent"  read the hello and say nothing until the client gives up
        "half"    read the hello, start a handshake record, then close the connection
        "suite:000a"  read the hello, answer with a TLS 1.2 ServerHello choosing that suite
        "tls"     a real TLS server with the given context

    For the fallback ladder: every step of it can be shown what a real network does to it.
    """

    ALERT = bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])

    def __init__(self, steps: list[str], context: ssl.SSLContext | None = None) -> None:
        self.steps = list(steps)
        self.context = context
        self.seen: list[str] = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            step = self.steps[min(len(self.seen), len(self.steps) - 1)]
            self.seen.append(step)
            threading.Thread(target=self._serve, args=(connection, step), daemon=True).start()

    def _serve(self, connection: socket.socket, step: str) -> None:
        connection.settimeout(30)
        if step == "tls":
            assert self.context is not None
            with (
                contextlib.suppress(ssl.SSLError, OSError),
                connection,
                self.context.wrap_socket(connection, server_side=True) as tls,
            ):
                tls.recv(1)
            return
        with contextlib.suppress(OSError):
            connection.recv(4096)
            if step == "alert":
                connection.sendall(self.ALERT)
            elif step == "reset":
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            elif step == "silent":
                connection.recv(4096)
            elif step == "half":
                connection.sendall(bytes([0x16, 0x03, 0x03, 0x00, 0x40, 0x02, 0x00, 0x00]))
            elif step.startswith("suite:"):
                connection.sendall(server_hello(int(step.removeprefix("suite:"), 16)))
        connection.close()

    def close(self) -> None:
        self.listener.close()


def scripted(steps: list[str], action, context: ssl.SSLContext | None = None):
    """Run `action(port)` against a ScriptedServer, and return (what it returns, the steps used)."""
    server = ScriptedServer(steps, context)
    try:
        return asyncio.run(asyncio.wait_for(action(server.port), 60)), server.seen
    finally:
        server.close()
