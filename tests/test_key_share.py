"""The group a server negotiates, read with the key shares a post-quantum client sends.

The scan sent a share for X25519 alone. A server with a plain list of groups, as nginx has with
`ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1:secp384r1`, takes a group it has a share for, so
it read as X25519 while OpenSSL and the browsers got the hybrid. Nothing here leaves the machine.
"""
import asyncio
import contextlib
import random
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time

import pytest
from local_tls import LocalServer, make_identity

from pqc_scan import probes, tls_probe
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine

HYBRID, X25519, P256, P384 = 0x11EC, 0x001D, 0x0017, 0x0018
NGINX = [HYBRID, X25519, P256, P384]
SIZES = {HYBRID: 1088 + 32, X25519: 32, P256: 65, P384: 97}


def _record(kind: int, body: bytes) -> bytes:
    return bytes([kind, 3, 3]) + len(body).to_bytes(2, "big") + body


def _hello(group: int, retry: bool = False) -> bytes:
    """A ServerHello that took a share for `group`, or a HelloRetryRequest that asks for one."""
    share = struct.pack(">H", group) if retry else struct.pack(">HH", group, SIZES.get(group, 32)) + bytes(SIZES.get(group, 32))
    extensions = b"\x00\x2b\x00\x02\x03\x04" + struct.pack(">HH", 51, len(share)) + share
    body = (b"\x03\x03" + (tls_probe.HRR_RANDOM if retry else bytes(32)) + b"\x20" + bytes(32) + b"\x13\x02\x00"
            + len(extensions).to_bytes(2, "big") + extensions)
    return b"\x02" + len(body).to_bytes(3, "big") + body


def _alert(number: int) -> bytes:
    return _record(0x15, bytes([2, number]))


def _read(hello: bytes) -> tuple[list[int], dict[int, bytes]]:
    """The groups a ClientHello offers and the shares it sends, in order."""
    at = 5 + 4 + 2 + 32
    at += 1 + hello[at]
    at += 2 + int.from_bytes(hello[at:at + 2], "big")
    at += 1 + hello[at]
    end, at = at + 2 + int.from_bytes(hello[at:at + 2], "big"), at + 2
    groups: list[int] = []
    shares: dict[int, bytes] = {}
    while at < end:
        number, length = struct.unpack(">HH", hello[at:at + 4])
        body, at = hello[at + 4:at + 4 + length], at + 4 + length
        if number == 10:
            groups = [int.from_bytes(body[i:i + 2], "big") for i in range(2, len(body), 2)]
        elif number == 51:
            i = 2
            while i < len(body):
                code, size = struct.unpack(">HH", body[i:i + 4])
                shares[code], i = body[i + 4:i + 4 + size], i + 4 + size
    return groups, shares


def _openssl(*mine: int):
    """How OpenSSL chooses with a plain list: a group it has a share for, or else a retry."""
    def answer(hello: bytes) -> bytes:
        groups, shares = _read(hello)
        for group in mine:
            if group in shares:
                return _record(0x16, _hello(group))
        for group in mine:
            if group in groups:
                return _record(0x16, _hello(group, retry=True))
        return _alert(40)
    return answer


class Server:
    """Gives each connection's ClientHello to `answer`: bytes to send, or None to say nothing."""

    def __init__(self, answer) -> None:
        self.answer = answer
        self.hellos: list[bytes] = []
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
        with contextlib.suppress(OSError), connection:
            connection.settimeout(10)
            head = self._exactly(connection, 5)
            hello = head + self._exactly(connection, int.from_bytes(head[3:5], "big"))
            self.hellos.append(hello)
            reply = self.answer(hello)
            if reply is None:
                connection.recv(1)
            elif reply == "reset":
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            else:
                connection.sendall(reply)

    @staticmethod
    def _exactly(connection: socket.socket, size: int) -> bytes:
        data = b""
        while len(data) < size:
            more = connection.recv(size - len(data))
            if not more:
                raise OSError("closed")
            data += more
        return data


def _ask(answer, timeout: float = 5.0):
    server = Server(answer)
    try:
        return asyncio.run(tls_probe.probe_negotiated("127.0.0.1", server.port, timeout)), server.hellos
    finally:
        server.listener.close()


def test_the_hello_sends_the_shares_of_a_post_quantum_client():
    _, [hello] = _ask(_openssl(X25519))
    groups, shares = _read(hello)
    assert list(shares) == [HYBRID, X25519] and groups[:2] == [HYBRID, X25519]
    assert [len(share) for share in shares.values()] == [1184 + 32, 32]
    # The check a server makes of an ML-KEM key (FIPS 203, 7.2): every number is below 3329.
    key = shares[HYBRID][:1152]
    numbers = [n for i in range(0, 1152, 3) for v in [int.from_bytes(key[i:i + 3], "little")] for n in (v & 0xFFF, v >> 12)]
    assert len(numbers) == 768 and max(numbers) < 3329 and len(set(numbers)) > 500


@pytest.mark.parametrize("mine, group, name", [
    (NGINX, HYBRID, "X25519MLKEM768"),
    # Classical servers read as they did, by one hello.
    ([X25519, P256], X25519, "x25519"), ([P256, X25519], X25519, "x25519"),
    ([P256], P256, "secp256r1"), ([P384, P256], P384, "secp384r1"),
])
def test_the_group_is_the_one_a_post_quantum_client_gets(mine, group, name):
    found, hellos = _ask(_openssl(*mine))
    assert (found.group, found.status, found.reason) == (name, "supported", "server_hello")
    assert len(hellos) == 1


@pytest.mark.parametrize("trouble", [None, "reset", b"", _alert(40), _alert(50), _alert(70), b"HTTP/1.1 400 Bad Request\r\n\r\n",
                                     _record(0x16, _hello(X25519))[:40]],
                         ids=["silent", "reset", "close", "alert", "decode-error", "protocol-version", "http", "cut"])
def test_a_server_that_cannot_take_a_large_hello_is_asked_with_a_small_one(trouble):
    small = _openssl(X25519, P256)
    found, hellos = _ask(lambda hello: trouble if len(hello) > 1400 else small(hello), timeout=0.7)
    assert (found.group, found.status) == ("x25519", "supported")
    assert [list(_read(hello)[1]) for hello in hellos] == [[HYBRID, X25519], [X25519]]
    # The small hello still lists the hybrid, so a server that wants it can ask for it.
    found, _ = _ask(lambda hello: trouble if len(hello) > 1400 else _record(0x16, _hello(HYBRID, retry=True)), timeout=0.7)
    assert found.group == "X25519MLKEM768"


def test_a_server_that_never_answers_costs_one_wait():
    began = time.monotonic()
    found, hellos = _ask(lambda hello: None, timeout=1.5)
    assert (found.group, found.status, found.reason) == (None, "not_testable", "timeout")
    assert len(hellos) == 2 and time.monotonic() - began < 2.5


def test_a_server_that_is_only_slow_has_the_whole_time_for_the_first_hello():
    """It answers each hello after more than half of the time, so the second answer is too late."""
    def slow(hello: bytes) -> bytes:
        time.sleep(1.8)
        return _openssl(*NGINX)(hello)

    found, hellos = _ask(slow, timeout=3)
    assert (found.group, len(hellos)) == ("X25519MLKEM768", 2)


def test_a_server_that_refuses_the_second_connection_is_still_waited_for():
    def answer(hello: bytes):
        if len(hello) < 1400:
            return "reset"
        time.sleep(1.2)
        return _record(0x16, _hello(HYBRID))

    found, hellos = _ask(answer, timeout=2)
    assert (found.group, len(hellos)) == ("X25519MLKEM768", 2)


def test_a_server_without_tls13_is_asked_with_both_hellos_and_then_with_tls12():
    _, hellos = _ask(lambda hello: _alert(70))
    assert [b"\x00\x2b\x00\x03\x02\x03\x04" in hello for hello in hellos] == [True, True, False]


class _Stops:
    """A TLS server that answers `first` connections, each after `delay` seconds, and says nothing
    on any after them."""

    def __init__(self, context: ssl.SSLContext, first: int, delay: float = 0.0) -> None:
        self.server = LocalServer(context)
        self.left, self.delay, self.held = first, delay, []
        self.serve, self.server._serve = self.server._serve, self._serve
        self.port = self.server.port

    def _serve(self, connection: socket.socket) -> None:
        self.left -= 1
        if self.left < 0:
            self.held.append(connection)
        else:
            time.sleep(self.delay)
            self.serve(connection)


def test_a_server_that_goes_silent_keeps_its_row(tmp_path):
    """The whole scan of a host. Its budget is six timeouts. A probe that took two of them where it
    had one ran past it, and the version, the cipher and the certificate were lost with the group."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*make_identity(tmp_path))
    servers = [_Stops(context, first) for first in (1, 3, 8)]
    engine = RuleEngine("asd_ism")

    async def scan():
        return await asyncio.gather(*(
            probes.run_probe(Target(hostname="127.0.0.1", port=server.port, protocol="tls"),
                             probes.ProbeContext(engine=engine, timeout=1.5))
            for server in servers))

    try:
        rows = asyncio.run(scan())
    finally:
        for server in servers:
            server.server.close()
    for row in rows:
        assert not any("budget" in error for error in row.handshake_errors), row.handshake_errors
        assert row.observations["tls_version"] == "TLSv1.3" and row.observations["cipher_suite"]


@pytest.mark.parametrize("reply", [
    _hello(HYBRID, retry=True),             # asks again for the share it was sent
    _hello(P256),                           # takes a share nobody sent
    _hello(0x11ED), _hello(0x11ED, retry=True), _hello(0x9999),          # names what was not offered
], ids=["retry-for-a-sent-share", "unsent-share", "unoffered", "unoffered-retry", "unknown"])
def test_an_answer_that_is_no_choice_names_no_group(reply):
    small = _openssl(X25519)
    found, _ = _ask(lambda hello: _record(0x16, reply) if len(hello) > 1400 else small(hello))
    assert found.group == "x25519"
    found, _ = _ask(lambda hello: _record(0x16, reply if len(hello) > 1400 else _hello(HYBRID)))
    assert (found.group, found.status, found.reason) == (None, "not_testable", "group_not_offered")


def test_a_hello_spread_over_records_is_read():
    message = _hello(HYBRID)
    spread = b"".join(_record(0x16, message[at:at + 100]) for at in range(0, len(message), 100))
    found, hellos = _ask(lambda hello: spread)
    assert found.group == "X25519MLKEM768" and len(hellos) == 1


def test_a_random_reply_never_breaks_the_reader_or_reads_as_a_hybrid():
    drawn = random.Random(20261224)
    classical = [_record(0x16, _hello(X25519)), _record(0x16, _hello(P256, retry=True)), _alert(40)]

    async def ask(reply: bytes) -> tuple[int, bytes] | None:
        reader = asyncio.StreamReader()
        reader.feed_data(reply)
        reader.feed_eof()
        try:
            _, payload = await tls_probe._first_message(reader)
            return tls_probe._selected_group(payload)
        except (ValueError, struct.error, asyncio.IncompleteReadError):
            return None

    async def run() -> None:
        for _ in range(4000):
            reply = bytearray(drawn.choice(classical))
            for _ in range(drawn.randint(1, 4)):
                reply[drawn.randrange(len(reply))] = drawn.randrange(256)
            await ask(bytes(reply[:drawn.randint(1, len(reply))]))
        endless = _record(0x16, b"\x02\xff\xff\xff" + bytes(16000)) + _record(0x16, bytes(16000)) * 100
        assert await ask(endless) is None

    asyncio.run(run())


@pytest.mark.parametrize("first, delay", [(1000, 1.2), (3, 0.0)], ids=["slow", "silent-after-three"])
def test_a_server_without_tls13_keeps_its_key_exchange(tmp_path, first, delay):
    """The scan's first handshake says TLS 1.2, so the large hello is not sent. With it, TLS 1.2
    was asked third in the time of one probe: too late for a server that takes 0.4 of that time
    for each answer, and on the fourth connection of a server that answers three."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(*make_identity(tmp_path))
    server = _Stops(context, first, delay)
    try:
        row = asyncio.run(probes.run_probe(
            Target(hostname="127.0.0.1", port=server.port, protocol="tls"),
            probes.ProbeContext(engine=RuleEngine("asd_ism"), timeout=3)))
    finally:
        server.server.close()
    assert (row.observations["tls_version"], row.observations["negotiated_group"]) == ("TLSv1.2", "x25519")


@pytest.mark.parametrize("chose_tls12, shares", [(False, [HYBRID, X25519]), (True, [X25519])])
def test_only_a_server_known_to_have_no_tls13_misses_the_large_hello(chose_tls12, shares):
    server = Server(_openssl(*NGINX))
    try:
        asyncio.run(tls_probe.probe_negotiated("127.0.0.1", server.port, 5, chose_tls12=chose_tls12))
    finally:
        server.listener.close()
    assert [list(_read(hello)[1]) for hello in server.hellos] == [shares]


def test_the_whole_scan_sends_a_tls13_server_the_large_hello(tmp_path):
    """The scan tells the group probe whether the server took TLS 1.2. Were that always yes, this
    server, which takes the share it is given, would read as X25519. The scan's own hello
    for many groups gets the answer of a plain list, and every other connection real TLS 1.3."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(*make_identity(tmp_path))
    server, scripted = LocalServer(context), Server(_openssl(*NGINX))
    engine = RuleEngine("asd_ism")
    built: list[bytes] = []
    build, real = tls_probe._client_hello, server._serve

    def client_hello(*args, **kwargs):
        hello = build(*args, **kwargs)
        if len(_read(hello)[0]) > 1:
            built.append(hello)
        return hello

    def serve(connection: socket.socket) -> None:
        connection.settimeout(10)
        with contextlib.suppress(OSError):
            size = 5
            while len(hello := connection.recv(size, socket.MSG_PEEK)) < size or size == 5:
                if not hello:
                    break
                if len(hello) >= 5:
                    size = 5 + int.from_bytes(hello[3:5], "big")
                time.sleep(0.001)
            if hello in built:
                return scripted._serve(connection)
        real(connection)

    server._serve = serve
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(tls_probe, "_client_hello", client_hello)
            row = asyncio.run(probes.run_probe(
                Target(hostname="127.0.0.1", port=server.port, protocol="tls"),
                probes.ProbeContext(engine=engine, timeout=5)))
    finally:
        server.close()
        scripted.listener.close()
    assert (row.observations["tls_version"], row.observations["negotiated_group"]) == ("TLSv1.3", "X25519MLKEM768")
    assert [list(_read(hello)[1]) for hello in scripted.hellos] == [[HYBRID, X25519]]


def test_a_real_server_with_that_list_reads_as_the_hybrid(tmp_path):
    """OpenSSL 3.5 or newer, whose command takes the list nginx gives it."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("no openssl command")
    certificate, key = make_identity(tmp_path)
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    server = subprocess.Popen(
        [openssl, "s_server", "-accept", str(port), "-cert", certificate, "-key", key, "-tls1_3", "-quiet", "-www",
         "-groups", "X25519MLKEM768:X25519:secp256r1:secp384r1"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            if server.poll() is not None:
                pytest.skip("this openssl has no X25519MLKEM768")
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 1):
                break
            time.sleep(0.05)
        found = asyncio.run(tls_probe.probe_negotiated("127.0.0.1", port, 5))
    finally:
        server.kill()
        server.communicate()
    assert found.group == "X25519MLKEM768"
