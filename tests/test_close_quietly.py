"""Closing a connection leaves no task behind.

A close that never finished used to keep waiting behind `asyncio.shield`, as a task nothing
held. The garbage collector destroyed it later, still pending, and asyncio printed "Task was
destroyed but it is pending!" (seen three times in the NCS-2 live self-test of 0.7.2). The
tests collect garbage before the event loop ends, so such a task is destroyed while the
warning can be seen, and fail on the warning.
"""
from __future__ import annotations

import asyncio
import contextlib
import gc
import logging
import socket
import ssl
import threading
import time

import pytest
from local_tls import LocalServer, make_identity, scripted

from pqc_scan import collectors, dns_client, domain_probe, netutil, probes, tls_probe
from pqc_scan.models import Target
from pqc_scan.netutil import close_quietly
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe

DESTROYED = "Task was destroyed but it is pending"


class _Transport:
    def __init__(self):
        self.aborted = False

    def abort(self):
        self.aborted = True


class _Writer:
    """A stream whose close finishes after `delay` seconds, or never when delay is None."""

    def __init__(self, delay: float | None):
        self.delay = delay
        self.transport = _Transport()

    def close(self):
        pass

    async def wait_closed(self):
        if self.delay is None:
            await asyncio.get_running_loop().create_future()
        else:
            await asyncio.sleep(self.delay)


def _left_behind(caplog) -> list[str]:
    return [r.getMessage().splitlines()[0] for r in caplog.records if DESTROYED in r.getMessage()]


async def _left_running(before: set[asyncio.Task]) -> list[asyncio.Task]:
    """Tasks started since `before` that are still running, after collecting garbage."""
    gc.collect()
    await asyncio.sleep(0)
    return [t for t in asyncio.all_tasks() - before if t is not asyncio.current_task() and not t.done()]


def test_a_close_that_never_finishes_is_cut_and_leaves_no_task(caplog):
    writer = _Writer(None)

    async def go():
        before = asyncio.all_tasks()
        await close_quietly(writer, timeout=0.1)
        return await _left_running(before)

    with caplog.at_level(logging.ERROR, logger="asyncio"):
        pending = asyncio.run(go())
        gc.collect()
    assert pending == []
    assert _left_behind(caplog) == []
    assert writer.transport.aborted


def test_a_normal_close_that_hangs_still_gets_its_limit():
    writer = _Writer(None)
    started = time.perf_counter()
    asyncio.run(close_quietly(writer, timeout=0.3))
    assert time.perf_counter() - started >= 0.25
    assert writer.transport.aborted


def test_a_close_that_finishes_is_not_aborted(caplog):
    writer = _Writer(0.01)
    with caplog.at_level(logging.ERROR, logger="asyncio"):
        asyncio.run(close_quietly(writer, timeout=1.0))
        gc.collect()
    assert not writer.transport.aborted
    assert _left_behind(caplog) == []


def test_a_cancelled_close_aborts_passes_the_cancel_on_and_leaves_no_task(caplog):
    writer = _Writer(None)

    async def go():
        before = asyncio.all_tasks()
        closing = asyncio.create_task(close_quietly(writer, timeout=10.0))
        await asyncio.sleep(0.05)
        closing.cancel()
        with pytest.raises(asyncio.CancelledError):
            await closing
        assert closing.cancelled() and writer.transport.aborted
        return await _left_running(before)

    with caplog.at_level(logging.ERROR, logger="asyncio"):
        pending = asyncio.run(go())
        gc.collect()
    assert pending == []
    assert _left_behind(caplog) == []


def test_a_cancel_that_came_just_before_the_close_is_passed_on_too():
    """Ctrl+C is a signal: it can cancel the task between two of its own lines."""
    writer = _Writer(None)

    async def go():
        async def work():
            asyncio.current_task().cancel()
            await close_quietly(writer, timeout=10.0)

        task = asyncio.create_task(work())
        await asyncio.wait([task])
        return task.cancelled()

    assert asyncio.run(go()) and writer.transport.aborted


def test_a_time_limit_that_ends_during_a_close_ends_its_block():
    """It was discarded, and what the limit was around went on without one."""
    writer = _Writer(None)

    async def go():
        async with asyncio.timeout(0.05):
            await close_quietly(writer, timeout=10.0)
            raise AssertionError("went on")

    with pytest.raises(TimeoutError):
        asyncio.run(go())
    assert writer.transport.aborted


def test_the_limit_of_the_close_itself_stays_quiet_inside_another():
    writer = _Writer(None)

    async def go():
        async with asyncio.timeout(10):
            await close_quietly(writer, timeout=0.05)
            await asyncio.sleep(0)          # a cancel left behind would arrive here
            return asyncio.current_task().cancelling()

    assert asyncio.run(go()) == 0 and writer.transport.aborted


def test_a_second_close_of_a_stream_whose_close_was_cut_is_quiet():
    """Its wait then raises CancelledError although nobody asked to stop."""
    class Cut(_Writer):
        async def wait_closed(self):
            closed = asyncio.get_running_loop().create_future()
            closed.cancel()
            await closed

    writer = Cut(None)
    asyncio.run(close_quietly(writer))
    assert writer.transport.aborted


@pytest.fixture(scope="module")
def identity(tmp_path_factory) -> tuple[str, str]:
    return make_identity(tmp_path_factory.mktemp("close"))


def _client() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


async def _handed_to_tls(port: int) -> tuple[asyncio.StreamWriter, str]:
    """A stream handed to TLS, and how the handshake ended."""
    _, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        await asyncio.wait_for(writer.start_tls(_client(), server_hostname="127.0.0.1"), 0.5)
    except TimeoutError:
        return writer, "timed out"
    except OSError as error:
        return writer, type(error).__name__
    return writer, "up"


@pytest.mark.parametrize(("step", "ended"), [
    ("silent", "timed out"), ("reset", "ConnectionResetError"), ("alert", "SSLError"),
])
def test_a_stream_whose_tls_never_came_up_is_aborted_at_once(step, ended, caplog):
    # Its close can never finish: the stream is never told the connection is gone. It used to
    # wait the whole limit (2 s by default) for nothing.
    async def go(port: int):
        before = asyncio.all_tasks()
        writer, outcome = await _handed_to_tls(port)
        never = netutil._tls_never_came_up(writer)
        started = time.perf_counter()
        await close_quietly(writer)
        took = time.perf_counter() - started
        return outcome, never, took, writer.transport.is_closing(), await _left_running(before)

    with caplog.at_level(logging.ERROR, logger="asyncio"):
        (outcome, never, took, closing, pending), _ = scripted([step], go)
        gc.collect()
    assert outcome == ended
    assert never
    assert took < 0.5
    assert closing
    assert pending == []
    assert _left_behind(caplog) == []


def test_a_stream_whose_tls_came_up_gets_the_normal_close(identity):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(*identity)

    async def go(port: int):
        writer, outcome = await _handed_to_tls(port)
        never = netutil._tls_never_came_up(writer)
        await close_quietly(writer, timeout=1.0)
        return outcome, never

    (outcome, never), _ = scripted(["tls"], go, server)
    assert outcome == "up"
    assert never is False


def test_a_plain_stream_gets_the_normal_close():
    async def go(port: int):
        _, writer = await asyncio.open_connection("127.0.0.1", port)
        never = netutil._tls_never_came_up(writer)
        started = time.perf_counter()
        await close_quietly(writer)
        return never, time.perf_counter() - started

    (never, took), _ = scripted(["silent"], go)
    assert never is False
    assert took < 0.5


@pytest.mark.parametrize("step", ["silent", "reset"])
def test_a_tls_handshake_that_got_no_answer_returns_without_the_wait_and_leaves_no_task(step, caplog, monkeypatch):
    # The case from the live self-test: the strict handshake times out (or is reset), and the
    # stream it was on is closed afterwards. The result is the same as before; only the wait
    # after it is gone.
    took: list[float] = []

    async def timed(writer, timeout=2.0):
        started = time.perf_counter()
        await close_quietly(writer, timeout)
        if writer is not None:
            took.append(time.perf_counter() - started)

    monkeypatch.setattr(collectors, "close_quietly", timed)

    async def scan(port: int):
        # On 3.11 the harness's own wait_for runs this in a task of its own: only tasks
        # started by the scan count.
        before = asyncio.all_tasks()
        context = ProbeContext(engine=RuleEngine("asd_ism"), timeout=0.5)
        finding = await run_probe(Target(hostname="127.0.0.1", port=port, protocol="tls"), context)
        return finding, await _left_running(before)

    with caplog.at_level(logging.ERROR, logger="asyncio"):
        (finding, pending), _ = scripted([step], scan)
        gc.collect()
    assert finding.not_testable_reason == {"silent": "timeout", "reset": "connection_reset"}[step]
    assert took and max(took) < 0.5
    assert pending == []
    assert _left_behind(caplog) == []


# --- An answer that was read is kept, however the close goes ----------------------------------

class _NeverCloses(LocalServer):
    """An HTTPS server that sends `answer` and then neither closes nor answers a close."""

    def __init__(self, context: ssl.SSLContext, answer: bytes) -> None:
        self.answer = answer
        self.over = threading.Event()
        super().__init__(context)

    def _serve(self, connection: socket.socket) -> None:
        connection.settimeout(10)
        with (
            contextlib.suppress(ssl.SSLError, OSError),
            connection,
            self.context.wrap_socket(connection, server_side=True) as tls,
        ):
            tls.recv(4096)
            tls.sendall(self.answer)
            self.over.wait(20)

    def close(self) -> None:
        self.over.set()
        super().close()


@pytest.mark.parametrize(("fetch", "answer", "read"), [
    (domain_probe._fetch_hsts, b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\n\r\n",
     ("max-age=31536000", 31536000, True)),
    (domain_probe._fetch_hsts, b"HTTP/1.1 200 OK\r\n\r\n", (None, None, True)),
    (domain_probe._fetch_mta_sts_policy, b"HTTP/1.1 200 OK\r\n\r\nversion: STSv1\nmode: enforce\n", ("enforce", True)),
    (domain_probe._fetch_mta_sts_policy, b"HTTP/1.1 404 Not Found\r\n\r\n", (None, True)),
], ids=["hsts", "no-hsts", "mta-sts", "no-mta-sts"])
def test_a_site_that_answers_and_never_closes_is_read(monkeypatch, identity, fetch, answer, read):
    """The timeout ends during the close: the close alone takes its whole 2 seconds."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*identity)
    server = _NeverCloses(context, answer)
    real = asyncio.open_connection

    async def here(host, port, ssl=None, ssl_handshake_timeout=None):
        return await real("127.0.0.1", server.port, ssl=_client(), ssl_handshake_timeout=ssl_handshake_timeout)

    monkeypatch.setattr(asyncio, "open_connection", here)
    started = time.perf_counter()
    try:
        assert asyncio.run(fetch("example.com", 1.0)) == read
    finally:
        server.close()
    assert 1.5 < time.perf_counter() - started < 5


def _slow_close(monkeypatch, first: int = 1) -> list[int]:
    """Every close from the `first` on takes longer than the time limits of these tests."""
    real, closes = asyncio.StreamWriter.wait_closed, []

    async def wait_closed(self):
        closes.append(1)
        if len(closes) >= first:
            await asyncio.sleep(1.2)
        await real(self)

    monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", wait_closed)
    return closes


_LIMIT = 0.5


@pytest.mark.parametrize("probe", [
    lambda port: tls_probe.probe_group("127.0.0.1", port, "x25519", _LIMIT),
    lambda port: tls_probe.probe_tls12_flight("127.0.0.1", port, [0xC02F], _LIMIT),
    lambda port: tls_probe.probe_dhe_modulus("127.0.0.1", port, _LIMIT),
    lambda port: tls_probe.probe_encrypt_then_mac("127.0.0.1", port, 0x000A, _LIMIT),
    lambda port: tls_probe.probe_legacy_cipher("127.0.0.1", port, _LIMIT),
    lambda port: tls_probe.enumerate_cipher_suites("127.0.0.1", port, _LIMIT, suites={0x000A: "3DES"}),
    lambda port: tls_probe.probe_tls_version("127.0.0.1", port, "TLSv1.2", _LIMIT),
    lambda port: tls_probe.enumerate_tls12_groups("127.0.0.1", port, ["secp256r1"], _LIMIT, deadline=5.0),
    lambda port: tls_probe.probe_ocsp_stapling("127.0.0.1", port, ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"], _LIMIT),
    lambda port: tls_probe.enumerate_groups("127.0.0.1", port, _LIMIT, groups=["x25519"]),
], ids=["group", "flight", "dhe", "encrypt-then-mac", "legacy", "suites", "version", "tls12-groups", "ocsp-stapling", "groups"])
@pytest.mark.parametrize("step", ["alert", "suite:000a"])
def test_a_limit_that_ends_during_the_close_keeps_the_answer(monkeypatch, step, probe):
    usual, _ = scripted([step], probe)
    assert "timeout" not in str(usual)
    closes = _slow_close(monkeypatch)
    late, _ = scripted([step], probe)
    assert late == usual and closes


@pytest.mark.parametrize(("newest", "chose_tls12", "first"), [
    (ssl.TLSVersion.TLSv1_3, False, 1),
    # On TLS 1.2 the first connection is closed before the second is opened, inside the limit.
    (ssl.TLSVersion.TLSv1_2, True, 2),
], ids=["tls13", "tls12"])
def test_the_limit_of_the_negotiated_group_keeps_the_answer_too(monkeypatch, identity, newest, chose_tls12, first):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = newest
    context.load_cert_chain(*identity)
    server = LocalServer(context)

    def ask():
        return asyncio.run(tls_probe.probe_negotiated("127.0.0.1", server.port, 1.0, chose_tls12=chose_tls12))

    try:
        usual = ask()
        assert usual.status == "supported" and usual.group
        closes = _slow_close(monkeypatch, first)
        assert ask() == usual and len(closes) >= first
    finally:
        server.close()


def test_a_dns_answer_over_tcp_is_kept(monkeypatch):
    answer = b"\x12\x34" + bytes(20)

    async def go():
        async def serve(reader, writer):
            await reader.read(100)
            writer.write(len(answer).to_bytes(2, "big") + answer)
            await writer.drain()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port, real, loop = server.sockets[0].getsockname()[1], asyncio.open_connection, asyncio.get_running_loop()

        async def here(*_):
            return await real("127.0.0.1", port)

        connect = loop.sock_connect

        async def sock_connect(sock, address):
            if sock.type != socket.SOCK_DGRAM:              # open_connection uses this too
                await connect(sock, address)

        async def nothing(*_):
            return None

        async def cut_short(*_):
            return b"\x12\x34\x82" + bytes(9)            # the TC bit: ask again over TCP

        monkeypatch.setattr(asyncio, "open_connection", here)
        monkeypatch.setattr(loop, "sock_connect", sock_connect)
        monkeypatch.setattr(loop, "sock_sendall", nothing)
        monkeypatch.setattr(loop, "sock_recv", cut_short)
        try:
            return await dns_client.exchange(b"query", "127.0.0.1", _LIMIT)
        finally:
            server.close()

    closes = _slow_close(monkeypatch)
    assert asyncio.run(go()) == answer and closes


def _greets(monkeypatch, serve, timeout=_LIMIT):
    """What sniff_protocol makes of a server that runs `serve(reader, writer)`, and how long it took."""
    async def go():
        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        started = time.perf_counter()
        try:
            named = await probes.sniff_protocol(Target(hostname="127.0.0.1", port=server.sockets[0].getsockname()[1]), timeout)
            return named, time.perf_counter() - started
        finally:
            server.close()

    return asyncio.run(asyncio.wait_for(go(), 20))


@pytest.mark.parametrize("greeting, named", [
    (b"SSH-2.0-x\r\n", "ssh"), (b"220 mail\r\n", "starttls:smtp"), (b"* OK\r\n", "starttls:imap"), (b"+OK\r\n", "starttls:pop3"),
])
def test_a_greeting_is_kept_when_the_limit_ends_during_the_close(monkeypatch, greeting, named):
    async def serve(reader, writer):
        writer.write(greeting)
        await writer.drain()

    closes = _slow_close(monkeypatch)
    assert _greets(monkeypatch, serve)[0] == named and closes


def test_a_greeting_is_kept_when_the_close_fails(monkeypatch):
    async def serve(reader, writer):
        writer.write(b"SSH-2.0-x\r\n")
        await writer.drain()

    async def broken(self):
        raise ConnectionResetError

    monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", broken)
    assert _greets(monkeypatch, serve)[0] == "ssh"


@pytest.mark.parametrize("sent", [None, b"", b"\x00" * 64, b"\xff\xfe" * 40, b"ssh-2.0", b"HTTP/1.1 400\r\n", b"flood"])
def test_a_hostile_greeting_names_nothing_and_is_bounded(monkeypatch, sent):
    """None says nothing and never closes; "flood" never stops sending."""
    async def serve(reader, writer):
        with contextlib.suppress(OSError):
            if sent is None:
                await asyncio.sleep(10)
            while sent == b"flood":
                writer.write(b"x" * 65536)
                await writer.drain()
            writer.write(sent or b"")
            writer.close()

    named, seconds = _greets(monkeypatch, serve)
    assert named is None and seconds < 4


def test_a_cancel_while_the_greeting_connection_closes_is_passed_on(monkeypatch):
    async def go():
        async def serve(reader, writer):
            writer.write(b"SSH-2.0-x\r\n")

        closing = asyncio.Event()

        async def never(self):
            closing.set()
            await asyncio.get_running_loop().create_future()

        monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", never)
        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        try:
            task = asyncio.create_task(
                probes.sniff_protocol(Target(hostname="127.0.0.1", port=server.sockets[0].getsockname()[1]), 5.0))
            await asyncio.wait_for(closing.wait(), 5)
            task.cancel()
            await asyncio.wait([task])
            return task.cancelled()
        finally:
            server.close()

    assert asyncio.run(go())
