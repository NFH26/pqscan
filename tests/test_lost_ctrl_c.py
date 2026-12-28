"""Ctrl+C, or any cancel, that arrives just as a connection opens or while one closes.

As one opened, asyncio.wait_for dropped it before Python 3.12. While one closed, close_quietly did,
on every version. The scan or the self-test went on. Nothing here leaves the machine.
"""
import ast
import asyncio
import contextlib
import gc
import os
import socket
import ssl
import subprocess
import sys
import time
import warnings
from pathlib import Path

import pytest
from local_tls import LocalServer, make_identity

from pqc_scan import collectors, dns_client, domain_probe, revocation
from pqc_scan.discovery import _probe_port
from pqc_scan.ike_probe import probe_ike
from pqc_scan.models import Target
from pqc_scan.netutil import time_limit
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe
from pqc_scan.ssh_probe import probe_ssh

ROOT = Path(__file__).parent.parent

# --- The program itself -----------------------------------------------------------------------

# `pqc`, with a Ctrl+C at the moment its first connection opens. The server never says anything.
_INTERRUPTED = """
import asyncio, signal, socket, sys, time
signal.signal(signal.SIGINT, signal.default_int_handler)
from pqc_scan import cli, local_servers
opened = asyncio.open_connection
async def open_connection(*args, **kwargs):
    made = await opened(*args, **kwargs)
    if asyncio.open_connection is open_connection:
        asyncio.open_connection = opened
        print("opened", flush=True)
        signal.raise_signal(signal.SIGINT)
    return made
asyncio.open_connection = open_connection
local_servers.KINDS["rc4"] = lambda made: lambda connection: time.sleep(60)
load = cli.load_cases
cli.load_cases = lambda name: [case for case in load(name) if case.get("local") == "rc4"]
silent = socket.create_server(("127.0.0.1", 0))
place = f"127.0.0.1:{silent.getsockname()[1]}"
sys.argv = ["pqc", *(place if word == "PLACE" else word for word in sys.argv[1:])]
cli.main()
"""
_SCAN = ["PLACE", "-y", "--profile", "asd_ism", "--cache-dir", "cache", "--out", "out", "--timeout", "30"]


@pytest.mark.parametrize("arguments", [
    ["selftest", "--timeout", "30", "--report", ""],
    _SCAN,
    [*_SCAN, "--protocol", "ssh"],
    [*_SCAN, "--protocol", "starttls:smtp"],
], ids=["selftest", "scan", "scan-ssh", "scan-starttls"])
def test_ctrl_c_as_a_connection_opens_stops_the_run(tmp_path, arguments):
    child = subprocess.Popen(
        [sys.executable, "-c", _INTERRUPTED, *arguments], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, encoding="utf-8", cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8", "TMPDIR": str(tmp_path)},
    )
    try:
        assert any(line == "opened\n" for line in child.stdout)
        # Lost, it waits for the server until a timeout of 30 seconds.
        assert child.wait(15) == 130
    finally:
        child.kill()
        child.communicate()
    assert not list(tmp_path.glob("pqscan-selftest-*"))


# `pqc`, with a Ctrl+C as its first connection starts to close. The server refuses every hello.
_INTERRUPTED_CLOSE = """
import asyncio, signal, socket, sys, threading
signal.signal(signal.SIGINT, signal.default_int_handler)
from pqc_scan import cli, discovery
waits = asyncio.StreamWriter.wait_closed
async def wait_closed(self):
    asyncio.StreamWriter.wait_closed = waits
    print("closing", flush=True)
    signal.raise_signal(signal.SIGINT)
    await waits(self)
asyncio.StreamWriter.wait_closed = wait_closed
opens = asyncio.open_connection
async def open_connection(*args, **kwargs):
    print("opening", flush=True)
    return await opens(*args, **kwargs)
asyncio.open_connection = open_connection
load = cli.load_cases
cli.load_cases = lambda name: [case for case in load(name) if case.get("local") == "rc4"]
server = socket.create_server(("127.0.0.1", 0))
def serve():
    while True:
        connection, _ = server.accept()
        connection.settimeout(5)
        try:
            if "starttls:smtp" in sys.argv:
                for reply in (b"220 mail.example ESMTP\\r\\n", b"250 STARTTLS\\r\\n"):
                    connection.sendall(reply)
                    connection.recv(1024)
                connection.sendall(b"220 go ahead\\r\\n")
            if "--discover" not in sys.argv:
                connection.recv(4096)
                connection.sendall(bytes([21, 3, 3, 0, 2, 2, 40]))
        except OSError:
            pass
        connection.close()
threading.Thread(target=serve, daemon=True).start()
port = server.getsockname()[1]
discovery.candidate_ports = cli.candidate_ports = lambda: {port: "tls"}
sys.argv = ["pqc", *(f"127.0.0.1:{port}" if word == "PLACE" else word for word in sys.argv[1:])]
cli.main()
"""


@pytest.mark.parametrize("arguments", [
    ["selftest", "--timeout", "30", "--report", ""],
    _SCAN,
    [*_SCAN, "--protocol", "starttls:smtp"],
    [*_SCAN, "--discover"],
], ids=["selftest", "scan", "scan-starttls", "discover"])
def test_ctrl_c_as_a_connection_closes_stops_the_run(tmp_path, arguments):
    ended = subprocess.run(
        [sys.executable, "-c", _INTERRUPTED_CLOSE, *arguments], capture_output=True, text=True, encoding="utf-8",
        timeout=60, cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8", "TMPDIR": str(tmp_path)},
    )
    before, closing, after = ended.stdout.partition("closing\n")
    assert closing and "opening\n" in before, ended.stderr
    # Lost, the exit code was often right all the same, but only once the host was done.
    assert "opening\n" not in after
    assert ended.returncode == 130, ended.stdout + ended.stderr
    assert not list(tmp_path.glob("pqscan-selftest-*"))


# --- Every connection of every probe ----------------------------------------------------------

class _Smtp(LocalServer):
    """SMTP that offers STARTTLS. After `answers` connections it says nothing."""

    def __init__(self, context: ssl.SSLContext, answers: int = 10_000) -> None:
        self.answers = answers
        super().__init__(context)

    def _serve(self, connection: socket.socket) -> None:
        self.answers -= 1
        connection.settimeout(10)
        with contextlib.suppress(OSError), connection:
            if self.answers < 0:
                connection.recv(1)
                return
            for reply in (b"220 mail.example ESMTP\r\n", b"250 STARTTLS\r\n", b"220 go ahead\r\n"):
                connection.sendall(reply)
                if not reply.startswith(b"220 go"):
                    connection.recv(1024)
            super()._serve(connection)


@pytest.fixture(scope="module")
def context(tmp_path_factory) -> ssl.SSLContext:
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    made.load_cert_chain(*make_identity(tmp_path_factory.mktemp("ctrl-c")))
    return made


def _scan(port: int, protocol: str, timeout: float = 5.0):
    return run_probe(Target(hostname="127.0.0.1", port=port, protocol=protocol),
                     ProbeContext(engine=RuleEngine("asd_ism"), timeout=timeout))


def _nothing_left(action):
    """What `action()` returns or raises. No task and no socket may be left behind."""
    async def go():
        before = asyncio.all_tasks()
        [outcome] = await asyncio.gather(asyncio.create_task(action()), return_exceptions=True)
        for _ in range(20):         # a transport closes in the next rounds of the loop
            await asyncio.sleep(0)
        return outcome, asyncio.all_tasks() - before

    gc.collect()
    with warnings.catch_warnings(record=True) as said:
        warnings.simplefilter("always")
        outcome, tasks = asyncio.run(go())
        kind, text = type(outcome), str(outcome)
        if isinstance(outcome, BaseException):
            outcome = kind(text)        # without the traceback, which would hold the socket
        gc.collect()
    assert tasks == set()
    assert [str(item.message) for item in said if issubclass(item.category, ResourceWarning)] == []
    return outcome


def _cancelled_at(monkeypatch, number: int, start):
    """Runs `start()` and cancels it when its connection `number` is open and the code that asked for
    it has not been told yet. The outcome, and how many connections were opened."""
    real = asyncio.open_connection
    count = 0

    async def action():
        task = asyncio.current_task()

        async def open_connection(*args, **kwargs):
            nonlocal count
            made = await real(*args, **kwargs)
            count += 1
            if count == number:
                loop = asyncio.get_running_loop()
                told = loop.create_future()
                loop.call_soon(told.set_result, None)
                loop.call_soon(task.cancel)
                try:
                    await told
                except asyncio.CancelledError:
                    made[1].transport.abort()       # as the real one does
                    raise
            return made

        monkeypatch.setattr(asyncio, "open_connection", open_connection)
        try:
            return await start()
        finally:
            monkeypatch.setattr(asyncio, "open_connection", real)

    return _nothing_left(action), count


@pytest.mark.parametrize("protocol, server", [("tls", LocalServer), ("starttls:smtp", _Smtp), ("ssh", LocalServer)])
def test_a_cancel_at_any_connection_of_a_scan_ends_it(monkeypatch, context, protocol, server):
    """The first connection, each group, the check of the certificate, and the rest."""
    running = server(context)
    timeout = 1.0 if protocol == "ssh" else 5.0         # this server says nothing to an SSH client
    try:
        _, total = _cancelled_at(monkeypatch, 0, lambda: _scan(running.port, protocol, timeout))
        assert total >= (1 if protocol == "ssh" else 10)
        for number in range(1, total + 1):
            outcome, _ = _cancelled_at(monkeypatch, number, lambda: _scan(running.port, protocol, timeout))
            assert isinstance(outcome, asyncio.CancelledError), f"connection {number} of {total}: {outcome!r}"
    finally:
        running.close()


def test_a_cancel_as_the_permissive_handshake_opens_ends_the_scan(monkeypatch, context):
    """The server refuses the first hellos, and then takes the permissive one."""
    real = LocalServer._serve
    refused = 0

    def serve(self, connection):
        nonlocal refused
        refused += 1
        if refused > 2:
            return real(self, connection)
        with contextlib.suppress(OSError), connection:
            connection.recv(4096)
            connection.sendall(b"\x15\x03\x03\x00\x02\x02\x28")

    monkeypatch.setattr(LocalServer, "_serve", serve)
    running = LocalServer(context)
    try:
        outcome, count = _cancelled_at(monkeypatch, 3, lambda: _scan(running.port, "tls"))
        assert isinstance(outcome, asyncio.CancelledError) and count == 3
    finally:
        running.close()


@pytest.mark.parametrize("start", [
    lambda port: _probe_port("127.0.0.1", port, "tls", 2.0),
    lambda port: domain_probe._fetch_hsts("example.com", 2.0),
    lambda port: domain_probe._fetch_mta_sts_policy("example.com", 2.0),
    lambda port: revocation.RevocationChecker()._fetch(f"http://example.com:{port}/", 1000, "127.0.0.1"),
], ids=["discover", "hsts", "mta-sts", "revocation"])
def test_a_cancel_as_the_other_connections_open_ends_them(monkeypatch, context, start):
    """HSTS, MTA-STS and --revocation had asyncio.timeout before."""
    running = LocalServer(context)
    real = asyncio.open_connection

    async def here(*args, **kwargs):
        return await real("127.0.0.1", running.port)

    async def address(*_):
        return "127.0.0.1"

    monkeypatch.setattr(asyncio, "open_connection", here)
    monkeypatch.setattr(revocation.RevocationChecker, "_address", address)
    monkeypatch.setattr(revocation, "has_address", lambda _: False)
    try:
        outcome, count = _cancelled_at(monkeypatch, 1, lambda: start(running.port))
        assert isinstance(outcome, asyncio.CancelledError) and count == 1
    finally:
        running.close()


def _cancelled_at_close(monkeypatch, number: int, start):
    """Runs `start()` and cancels it while close `number` waits. The outcome, and how many there were."""
    real = asyncio.StreamWriter.wait_closed
    count = 0

    async def action():
        task = asyncio.current_task()

        async def wait_closed(self):
            nonlocal count
            count += 1
            if count == number:
                asyncio.get_running_loop().call_soon(task.cancel)
                await asyncio.sleep(1)
            await real(self)

        monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", wait_closed)
        try:
            return await start()
        finally:
            monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", real)

    return _nothing_left(action), count


@pytest.mark.parametrize("protocol, server", [("tls", LocalServer), ("starttls:smtp", _Smtp), ("ssh", LocalServer)])
def test_a_cancel_at_any_close_of_a_scan_ends_it(monkeypatch, context, protocol, server):
    running = server(context)
    timeout = 1.0 if protocol == "ssh" else 5.0
    try:
        _, total = _cancelled_at_close(monkeypatch, 0, lambda: _scan(running.port, protocol, timeout))
        assert total >= (1 if protocol == "ssh" else 10)
        for number in range(1, total + 1):
            outcome, _ = _cancelled_at_close(monkeypatch, number, lambda: _scan(running.port, protocol, timeout))
            assert isinstance(outcome, asyncio.CancelledError), f"close {number} of {total}: {outcome!r}"
    finally:
        running.close()


def test_a_cancel_as_a_discovered_port_closes_ends_it(monkeypatch, context):
    running = LocalServer(context)
    try:
        outcome, count = _cancelled_at_close(monkeypatch, 1, lambda: _probe_port("127.0.0.1", running.port, "tls", 1.0))
        assert isinstance(outcome, asyncio.CancelledError) and count == 1
    finally:
        running.close()


def test_the_budget_of_a_host_that_ends_during_a_close_ends_the_host(monkeypatch, context):
    """It was dropped, and the host then had no limit at all."""
    running = LocalServer(context)
    real, closes = asyncio.StreamWriter.wait_closed, []

    async def never(self):
        if self.get_extra_info("ssl_object") is None:
            return await real(self)
        closes.append(1)                # the connection of the handshake, with the rest still to do
        await asyncio.get_running_loop().create_future()

    monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", never)
    given = ProbeContext(engine=RuleEngine("asd_ism"), timeout=1.0, host_budget_multiplier=1.0)
    started = time.perf_counter()
    try:
        row = _nothing_left(lambda: run_probe(Target(hostname="127.0.0.1", port=running.port, protocol="tls"), given))
    finally:
        running.close()
    assert closes and time.perf_counter() - started < 4
    assert (row.not_testable_reason, row.handshake_errors) == ("timeout", ["exceeded the 1s budget for this host"])


@pytest.mark.parametrize("probe", ["ike", "dns"])
def test_a_cancel_as_a_datagram_arrives_ends_the_probe(monkeypatch, probe):
    async def go():
        loop, task = asyncio.get_running_loop(), asyncio.current_task()

        async def sock_recv(sock, size):
            told = loop.create_future()
            loop.call_soon(told.set_result, None)
            loop.call_soon(task.cancel)
            await told
            return bytes(64)

        async def nothing(*_):
            return None

        monkeypatch.setattr(loop, "sock_recv", sock_recv)
        monkeypatch.setattr(loop, "sock_sendall", nothing)
        monkeypatch.setattr(loop, "sock_connect", nothing)
        if probe == "ike":
            return await probe_ike("127.0.0.1", 500, 2.0)
        return await dns_client.exchange(b"query", "127.0.0.1", 2.0)

    assert isinstance(_nothing_left(go), asyncio.CancelledError)


def test_wait_for_is_used_nowhere():
    """Before Python 3.12 it can drop a cancel, and nothing here may."""
    used = {
        path.name for path in (ROOT / "pqc_scan").glob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Attribute | ast.Name) and getattr(node, "attr", getattr(node, "id", "")) == "wait_for"
    }
    assert used == set()


# --- What a timeout does is as it was ---------------------------------------------------------

@pytest.mark.parametrize("seconds", [0, 0.0, -1, -0.5, float("-inf")])
def test_no_time_at_all_is_a_timeout_and_nothing_starts(seconds):
    async def go():
        async with time_limit(seconds):
            raise AssertionError("started")

    with pytest.raises(TimeoutError):
        asyncio.run(go())


def test_a_tiny_time_is_a_timeout_and_an_infinite_one_never_ends():
    async def go(seconds, wait):
        async with time_limit(seconds):
            await asyncio.sleep(wait)
            return "done"

    with pytest.raises(TimeoutError):
        asyncio.run(go(1e-9, 5))
    assert asyncio.run(go(float("inf"), 0.01)) == "done"


@pytest.mark.parametrize("cancel_first", [True, False])
def test_a_cancel_beside_a_timeout_is_a_cancel(cancel_first):
    async def go():
        async def work():
            async with time_limit(0.05):
                await asyncio.sleep(5)

        loop = asyncio.get_running_loop()
        task = asyncio.create_task(work())
        await asyncio.sleep(0)
        # Neither gets a turn of the loop before the other: both are there when the task goes on.
        if cancel_first:
            loop.call_later(0.02, lambda: (task.cancel(), time.sleep(0.06)))
        else:
            loop.call_later(0.02, lambda: (time.sleep(0.06), loop.call_soon(task.cancel)))
        await asyncio.wait([task])
        return task.cancelled()

    assert asyncio.run(go())


@pytest.mark.parametrize("timeout", [0, -1, 1e-9])
@pytest.mark.parametrize("listening", [True, False])
def test_a_scan_with_no_time_reads_as_a_timeout_whatever_the_server_does(context, timeout, listening):
    """Also where the port is closed: with no time, nobody is asked."""
    running = LocalServer(context)
    if not listening:
        running.close()

    async def collect():
        collector = collectors.NativeTLSCollector(timeout=timeout)
        return await collector.collect_tls(Target(hostname="127.0.0.1", port=running.port, protocol="tls"))

    try:
        assert _nothing_left(collect).errors == [f"timed out after {timeout}s during TCP connect"]
        ssh = _nothing_left(lambda: probe_ssh("127.0.0.1", running.port, timeout))
        assert ssh.errors == [f"timed out after {timeout}s during TCP connect"]
        assert ssh.not_testable_reason == "tcp_connect_timeout"
    finally:
        running.close()


@pytest.mark.parametrize("protocol", ["tls", "ssh"])
def test_a_host_with_no_time_reads_as_its_budget_being_over(context, protocol):
    running = LocalServer(context)
    try:
        row = _nothing_left(lambda: _scan(running.port, protocol, timeout=0))
        assert (row.not_testable_reason, row.handshake_errors) == ("timeout", ["exceeded the 0s budget for this host"])
    finally:
        running.close()


def test_a_certificate_check_that_stalls_in_starttls_closes_its_connection(monkeypatch, context):
    """The connection was left open until Python cleaned it up."""
    running = _Smtp(context)
    real = ssl.create_default_context
    made = 0

    def strict(*args, **kwargs):
        nonlocal made
        made += 1
        if made == 2:               # the first is for the scan, this one checks the certificate
            running.answers = 0
        return real(*args, **kwargs)

    monkeypatch.setattr(collectors.ssl, "create_default_context", strict)
    try:
        row = _nothing_left(lambda: _scan(running.port, "starttls:smtp", timeout=0.6))
        assert "timed out after 0.6s during strict certificate verification" in row.handshake_errors
    finally:
        running.close()
