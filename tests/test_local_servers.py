"""The live self-test's own servers: what they show, that they are judged, and how they are counted.
Nothing here leaves the machine, and no public site is asked."""
import asyncio
import contextlib
import os
import signal
import socket
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from pqc_scan import checks, local_servers, selftest
from pqc_scan.models import HostFinding
from pqc_scan.parsers import RuleEngine
from pqc_scan.selftest import FAIL, PASS, is_local, load_cases, run_cases_with_findings

sys.path.insert(0, str(Path(__file__).parent.parent / "tools"))
import release

PROFILES = ("asd_ism", "nca_ncs2")
KINDS = {"static_rsa", "dh2048", "dh1024", "3des", "null", "rc4", "wrong_host", "self_signed"}


def _local(profile: str) -> list[dict]:
    return [case for case in load_cases(profile) if case.get("local")]


def _run(profile: str, cases: list[dict], timeout: float = 10.0):
    return asyncio.run(run_cases_with_findings(cases, timeout=timeout, engine=RuleEngine(profile)))


@pytest.mark.parametrize("profile", PROFILES)
def test_every_local_case_is_right_and_says_it_is_local(profile):
    cases = _local(profile)
    assert {case["local"] for case in cases} == KINDS == set(local_servers.KINDS)
    results, findings, _ = _run(profile, cases)
    assert [(r.name, r.status, r.detail) for r in results if r.status != PASS] == []
    assert [r.endpoint for r in results] == [f"local server: {case['local']}" for case in cases]
    assert {f.target.hostname for f in findings} == {"localhost"} and len(findings) == 8
    by_name = {f.target.system_name: f for f in findings}
    seen = {case["local"]: by_name[case["name"]] for case in cases}
    # Each is what its name says, and not only bad enough to pass.
    assert "3DES" in seen["3des"].cipher_suite and "RC4" in seen["rc4"].cipher_suite and "NULL" in seen["null"].cipher_suite
    assert [seen[kind].negotiated_group for kind in ("static_rsa", "dh2048", "dh1024")] == ["rsa_kx", "dhe-2048", "dhe-1024"]
    assert "hostname_mismatch" in seen["wrong_host"].validation_failures
    assert "self_signed" not in seen["wrong_host"].validation_failures


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("asked, given", [
    ("static_rsa", "dh2048"), ("dh2048", "dh1024"), ("dh1024", "dh2048"), ("null", "rc4"), ("3des", "rc4"),
    ("rc4", "3des"), ("wrong_host", "self_signed"), ("self_signed", "wrong_host"),
])
def test_a_server_that_shows_something_else_is_wrong(monkeypatch, profile, asked, given):
    monkeypatch.setitem(local_servers.KINDS, asked, local_servers.KINDS[given])
    [result], _, _ = _run(profile, [case for case in _local(profile) if case["local"] == asked])
    assert result.status == FAIL and is_local(result.endpoint)


def test_a_local_server_that_gives_no_answer_is_wrong_and_not_unreachable(monkeypatch):
    """There is no network in between to blame."""
    monkeypatch.setitem(local_servers.KINDS, "rc4", lambda _: lambda connection: None)
    case = next(case for case in _local("asd_ism") if case["local"] == "rc4")
    [result], _, _ = _run("asd_ism", [case], timeout=2)
    assert result.status == FAIL and "the local server gave no usable answer" in result.detail


def test_a_server_that_does_not_start_is_wrong_and_the_others_run(monkeypatch):
    def broken(_):
        raise ValueError("no such cipher")

    monkeypatch.setitem(local_servers.KINDS, "dh1024", broken)
    results, _, _ = _run("asd_ism", _local("asd_ism"))
    wrong = [r for r in results if r.status != PASS]
    assert [(r.endpoint, r.status) for r in wrong] == [("local server: dh1024", FAIL)]
    assert "the server did not start (ValueError: no such cipher)" in wrong[0].detail


def test_the_ca_of_the_run_is_trusted_for_its_own_case_only(monkeypatch):
    """The case for another name is scanned alone and first, and the setting is put back."""
    monkeypatch.setenv("SSL_CERT_FILE", "/as/it/was")
    during: list[tuple[str, str]] = []

    async def probe(target, context):
        during.append((target.system_name, os.environ["SSL_CERT_FILE"]))
        await asyncio.sleep(0.01)
        return HostFinding(target=target, service="tls", not_testable_reason=None)

    monkeypatch.setattr(selftest, "run_probe", probe)
    monkeypatch.setattr(selftest, "check", lambda case, _: selftest.CaseResult(case["name"], selftest.endpoint_of(case), PASS))
    _run("asd_ism", _local("asd_ism"))
    assert during[0][0] == "Hostname mismatch is detected" and during[0][1].endswith("ca.pem")
    assert {value for _, value in during[1:]} == {"/as/it/was"} and len(during) == 8
    assert os.environ["SSL_CERT_FILE"] == "/as/it/was"


def test_the_servers_listen_on_loopback_and_end_with_the_run():
    servers = local_servers.LocalServers()
    port = servers.port("rc4")
    folder = servers.folder
    assert servers.port("rc4") == port and list(folder.iterdir())
    assert {listener.getsockname()[0] for listener in servers._listeners} <= {"127.0.0.1", "::1"}
    servers.close()
    assert not folder.exists()
    assert all(listener.fileno() == -1 for listener in servers._listeners)


def test_the_ports_close_with_the_run():
    """On Linux they did not: a closed socket still took one connection, from the thread waiting on it."""
    before = set(threading.enumerate())
    servers = local_servers.LocalServers()
    for kind in KINDS:
        servers.port(kind)
    addresses = [listener.getsockname()[:2] for listener in servers._listeners]
    started = set(threading.enumerate()) - before
    assert len(started) == len(addresses) >= len(KINDS)
    servers.close()

    def is_open(address: tuple[str, int]) -> bool:
        with contextlib.suppress(OSError), socket.create_connection(address, 5):
            return True
        return False

    # All at once: Windows takes two seconds to refuse one.
    with ThreadPoolExecutor(len(addresses)) as pool:
        assert not any(pool.map(is_open, addresses))
    for thread in started:
        thread.join(5)
    assert [thread for thread in started if thread.is_alive()] == []


# The live self-test as `pqc selftest` runs it, on one local server that never answers.
_KILLED = """
import os, signal, sys, time
# As in a terminal, however the tests were started: a job in the background ignores SIGINT.
signal.signal(signal.SIGINT, signal.default_int_handler)
for name in ("SIGTERM", "SIGHUP"):
    if hasattr(signal, name):
        signal.signal(getattr(signal, name), signal.SIG_DFL)
from pqc_scan import cli, local_servers
def silent(connection):
    print("ready", flush=True)
    time.sleep(60)
local_servers.KINDS["rc4"] = lambda made: made.files("localhost") and silent
close = local_servers.LocalServers.close
CHANGE
load = cli.load_cases
cli.load_cases = lambda name: [case for case in load(name) if case.get("local") == "rc4"]
sys.argv = ["pqc", "selftest", "--timeout", "30", "--report", ""]
cli.main()
"""


def _kill(tmp_path: Path, name: str, change: str = "") -> int:
    """Its exit code after the signal `name`. `change` is code that changes the program first."""
    child = subprocess.Popen(
        [sys.executable, "-c", _KILLED.replace("CHANGE", change)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        cwd=Path(__file__).parent.parent, env={**os.environ, "TMPDIR": str(tmp_path)},
    )
    try:
        assert any(line == "ready\n" for line in child.stdout)
        [folder] = tmp_path.glob("pqscan-selftest-*")
        assert list(folder.glob("*.key"))
        child.send_signal(getattr(signal, name))
        return child.wait(20)
    finally:
        child.kill()
        child.communicate()


_ASKED_FIRST = pytest.mark.skipif(os.name == "nt", reason="ending a process on Windows does not ask it first")


@_ASKED_FIRST
@pytest.mark.parametrize("name, code", [("SIGTERM", -15), ("SIGHUP", -1), ("SIGINT", 130)])
def test_a_killed_self_test_leaves_no_keys_and_ends_as_the_signal_does(tmp_path, name, code):
    """SIGINT is Ctrl+C, which cleaned up before and is as it was."""
    assert _kill(tmp_path, name) == code
    assert not list(tmp_path.glob("pqscan-selftest-*"))


@_ASKED_FIRST
@pytest.mark.parametrize("name, code", [("SIGTERM", -15), ("SIGHUP", -1), ("SIGINT", 130)])
def test_a_signal_that_another_thread_takes_ends_the_run_at_once(tmp_path, name, code):
    """The system picks the thread. The main one slept on, for up to the 30 seconds of --timeout."""
    change = f"""
import threading
def silent(connection):
    time.sleep(1)               # by now the main thread waits for the answer
    print("sent", flush=True)
    signal.pthread_kill(threading.get_ident(), signal.{name})
    time.sleep(60)
"""
    ended = subprocess.run(
        [sys.executable, "-c", _KILLED.replace("CHANGE", change)], capture_output=True, text=True, timeout=20,
        cwd=Path(__file__).parent.parent, env={**os.environ, "TMPDIR": str(tmp_path)},
    )
    assert "sent" in ended.stdout.splitlines()
    assert ended.returncode == code, ended.stderr
    assert not list(tmp_path.glob("pqscan-selftest-*"))


@_ASKED_FIRST
@pytest.mark.parametrize("name, code", [("SIGTERM", -15), ("SIGHUP", -1)])
def test_a_signal_while_the_servers_close_leaves_no_keys(tmp_path, name, code):
    """Ctrl+C ends the run, and the signal comes just as the first close begins."""
    change = f"""
closing = []
def close_and_signal(self):
    closing.append(1)
    if len(closing) == 1:
        os.kill(os.getpid(), signal.{name})
    close(self)
local_servers.LocalServers.close = close_and_signal
"""
    assert _kill(tmp_path, "SIGINT", change) == code
    assert not list(tmp_path.glob("pqscan-selftest-*"))


@_ASKED_FIRST
@pytest.mark.parametrize("name, code", [("SIGTERM", 143), ("SIGHUP", 129)])
def test_a_signal_ends_process_1_too(tmp_path, name, code):
    """Linux drops a default signal that process 1 sends itself, as in a container. The run went on
    with its servers closed, and called their cases wrong."""
    assert _kill(tmp_path, name, "signal.raise_signal = lambda number: None") == code
    assert not list(tmp_path.glob("pqscan-selftest-*"))


@_ASKED_FIRST
def test_a_clean_up_that_fails_does_not_keep_a_killed_run_alive(tmp_path):
    change = """
def fails(self):
    close(self)
    raise OSError("no")
local_servers.LocalServers.close = fails
"""
    assert _kill(tmp_path, "SIGTERM", change) == -15


# Where a signal can come while the folder is made, and whether the self-test handles it by then.
_MOMENTS = {
    "before the handlers": """
make = local_servers.LocalServers.__init__
def init(self):
    make(self)
    os.kill(os.getpid(), NUMBER)
local_servers.LocalServers.__init__ = init
""",
    "before the folder": """
make = os.mkdir
def mkdir(path, *args, **kwargs):
    if "pqscan-selftest-" in str(path):
        os.kill(os.getpid(), NUMBER)
    make(path, *args, **kwargs)
os.mkdir = mkdir
""",
    "after the folder": """
make = os.mkdir
def mkdir(path, *args, **kwargs):
    make(path, *args, **kwargs)
    if "pqscan-selftest-" in str(path):
        print("made", flush=True)
        os.kill(os.getpid(), NUMBER)
os.mkdir = mkdir
""",
}


@_ASKED_FIRST
@pytest.mark.parametrize("name, code", [("SIGTERM", -15), ("SIGHUP", -1), ("SIGINT", 130)])
@pytest.mark.parametrize("moment", _MOMENTS)
def test_a_signal_as_the_folder_is_made_leaves_none(tmp_path, moment, name, code):
    """The folder was made before the handlers were set, and a signal in between left it, empty."""
    program = _KILLED.replace("CHANGE", _MOMENTS[moment].replace("NUMBER", f"signal.{name}"))
    ended = subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, timeout=30,
        cwd=Path(__file__).parent.parent, env={**os.environ, "TMPDIR": str(tmp_path)},
    )
    assert ended.returncode == code, ended.stderr
    assert ("made" in ended.stdout.split()) == (moment == "after the folder")
    assert list(tmp_path.iterdir()) == []


def test_the_folder_is_made_with_the_first_keys_and_only_for_this_user():
    servers = local_servers.LocalServers()
    try:
        assert not servers.folder.exists()
        servers.port("rc4")
        assert os.name == "nt" or servers.folder.stat().st_mode & 0o777 == 0o700
    finally:
        servers.close()
    assert not servers.folder.exists()
    servers.close()
    with pytest.raises(RuntimeError, match="closed"):
        servers.port("3des")
    assert not servers.folder.exists()


@pytest.mark.parametrize("taken_by", ["a folder", "a link to a folder", "a link to nothing"])
def test_a_name_that_is_taken_is_never_used_nor_deleted(tmp_path, monkeypatch, taken_by):
    """The keys of the run were written into it, and it was deleted with all it held at the end."""
    monkeypatch.setattr(local_servers.tempfile, "gettempdir", lambda: str(tmp_path))
    servers = local_servers.LocalServers()
    place = servers.folder if taken_by == "a folder" else tmp_path / "theirs"
    if taken_by != "a link to nothing":
        place.mkdir()
        (place / "kept.txt").write_text("theirs")
    if taken_by != "a folder":
        try:
            servers.folder.symlink_to(place, target_is_directory=True)
        except OSError:
            pytest.skip("this system lets this user make no links")
    before = sorted(tmp_path.rglob("*"))
    for _ in range(2):                  # the second case of a run asks again
        with pytest.raises(FileExistsError):
            servers.port("rc4")
    servers.close()
    servers.close()
    assert sorted(tmp_path.rglob("*")) == before
    if taken_by != "a link to nothing":
        assert (place / "kept.txt").read_text() == "theirs"


def test_a_folder_this_run_made_is_used_again_and_deleted_once(monkeypatch):
    """Making the keys can fail after the folder is there. And once it is deleted its name is free."""
    servers = local_servers.LocalServers()
    real = local_servers._Certificates

    def fails(folder):
        raise OSError("disk full")

    try:
        monkeypatch.setattr(local_servers, "_Certificates", fails)
        with pytest.raises(OSError, match="disk full"):
            servers.port("rc4")
        assert servers.folder.is_dir()
        monkeypatch.setattr(local_servers, "_Certificates", real)
        assert servers.port("rc4")
        servers.close()
        assert not servers.folder.exists()
        servers.folder.mkdir()          # somebody else's now
        servers.close()
        assert servers.folder.is_dir()
    finally:
        servers.close()
        with contextlib.suppress(OSError):
            servers.folder.rmdir()


@_ASKED_FIRST
@pytest.mark.parametrize("name, code", [("SIGTERM", -15), ("SIGHUP", -1)])
def test_a_signal_as_a_taken_name_is_tried_deletes_nothing(tmp_path, name, code):
    """The signal comes inside the mkdir that fails, before the run can know whose folder it is."""
    taken = tmp_path / f"pqscan-selftest-{'0' * 32}"
    taken.mkdir()
    (taken / "kept.txt").write_text("theirs")
    change = "local_servers.secrets.token_hex = lambda size: '0' * 32\n" + _MOMENTS["before the folder"]
    ended = subprocess.run(
        [sys.executable, "-c", _KILLED.replace("CHANGE", change.replace("NUMBER", f"signal.{name}"))],
        capture_output=True, text=True, timeout=30, cwd=Path(__file__).parent.parent, env={**os.environ, "TMPDIR": str(tmp_path)},
    )
    assert ended.returncode == code, ended.stderr
    assert (taken / "kept.txt").read_text() == "theirs" and len(list(taken.iterdir())) == 1


def test_signals_are_handled_until_the_servers_are_closed(monkeypatch):
    """On every system. SIGHUP does not exist on Windows."""
    numbers = [getattr(signal, name) for name in ("SIGTERM", "SIGHUP") if hasattr(signal, name)]
    ended: list[int] = []
    monkeypatch.setattr(local_servers.signal, "raise_signal", ended.append)
    monkeypatch.setattr(local_servers.os, "_exit", ended.append)
    before = [signal.signal(number, signal.SIG_DFL) for number in numbers]
    try:
        for number in numbers:
            servers = local_servers.LocalServers()
            with servers.closed_when_killed():
                handler = signal.getsignal(number)
                assert callable(handler) and handler != signal.SIG_DFL
                handler(number, None)
                assert not servers.folder.exists() and ended == [number, 128 + number]
                assert signal.getsignal(number) == signal.SIG_DFL
                ended.clear()
            assert {signal.getsignal(number) for number in numbers} == {signal.SIG_DFL}

        class Watched(local_servers.LocalServers):
            def close(self) -> None:
                super().close()
                during.append([signal.getsignal(number) for number in numbers])

        during: list[list] = []
        servers = Watched()
        with servers.closed_when_killed():
            assert servers.port("rc4")
        assert not servers.folder.exists() and len(during) == 1
        assert signal.SIG_DFL not in during[0]
        assert {signal.getsignal(number) for number in numbers} == {signal.SIG_DFL}
        servers.close()
    finally:
        for number, handler in zip(numbers, before, strict=True):
            signal.signal(number, handler)


def test_a_signal_that_is_ignored_stays_ignored():
    """nohup ignores SIGHUP, and the self-test must go on under it."""
    before = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    servers = local_servers.LocalServers()
    try:
        with servers.closed_when_killed():
            assert signal.getsignal(signal.SIGTERM) == signal.SIG_IGN
        assert signal.getsignal(signal.SIGTERM) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGTERM, before)
        servers.close()


def test_the_self_test_runs_outside_the_main_thread_too():
    case = next(case for case in _local("asd_ism") if case["local"] == "rc4")
    with ThreadPoolExecutor(1) as pool:
        assert pool.submit(_run, "asd_ism", [case]).result(30)[0][0].status == PASS


def test_a_broken_hello_does_not_stop_a_local_server():
    servers = local_servers.LocalServers()
    try:
        port = servers.port("rc4")
        for sent in (b"", b"\x16\x03\x01\x00\x00", b"\x16\x03\x01\x00\x03abc", b"GET / HTTP/1.1\r\n\r\n", bytes(300)):
            with socket.create_connection(("127.0.0.1", port), 5) as connection:
                connection.sendall(sent)
        case = next(case for case in _local("asd_ism") if case["local"] == "rc4")
        assert _run("asd_ism", [case])[0][0].status == PASS
    finally:
        servers.close()


# --- What a case may name ---------------------------------------------------------------------

@pytest.mark.parametrize("changed, why", [
    ({"local": "ssl2"}, "there is no local server 'ssl2'"),
    ({"host": "scanme.example.org"}, "a case with a local server has the host localhost and the port 0"),
    ({"port": 443}, "a case with a local server has the host localhost and the port 0"),
    ({"local": None}, "localhost:0"),
])
def test_local_is_no_way_round_the_list_of_hosts(changed, why):
    case = {**_local("asd_ism")[0], **changed}
    allowed = selftest.allowed_endpoints()
    assert not any(host == "localhost" for host, _ in allowed)
    assert selftest.not_an_endpoint(case, allowed) == why
    with pytest.raises(Exception, match=r"not in selftest\.yaml"):
        _run("asd_ism", [case])


@pytest.mark.parametrize("profile", PROFILES)
def test_no_case_uses_badssl_and_the_offline_check_counts_the_local_ones(profile):
    assert not [case for case in load_cases(profile) if "badssl" in case["host"]]
    result = checks.check_selftest_cases(profile)
    assert result.ok and "but 8, which run on this machine" in result.detail


# --- The release ------------------------------------------------------------------------------

def _cases(reached: int, unreachable: int, local: int, status: str = "PASS") -> list[tuple[str, str, str, str]]:
    return ([(f"p{n}", f"host{n}.example:443", "PASS", "") for n in range(reached)]
            + [(f"u{n}", f"gone{n}.example:443", "UNREACHABLE", "") for n in range(unreachable)]
            + [(f"l{n}", "local server: rc4", status, "detail") for n in range(local)])


def test_the_release_line_gives_local_cases_a_count_of_their_own(capsys):
    release.run_live_selftest(["nca_ncs2"], lambda _: _cases(12, 3, 8))
    out = capsys.readouterr().out
    assert "ok (12 public correct, 3 unreachable; and 8 correct on local servers, not in the share)" in out


def test_local_cases_never_make_up_for_public_ones():
    # 11 of 15 is 73.3%. With the 8 local ones it would be 19 of 23, 82.6%.
    with pytest.raises(release.Stop, match=r"reached 11 of 15 public cases \(73\.3%\), and a release needs 75%"):
        release.run_live_selftest(["nca_ncs2"], lambda _: _cases(11, 4, 8))
    with pytest.raises(release.Stop, match="reached 0 of 0 public cases"):
        release.run_live_selftest(["nca_ncs2"], lambda _: _cases(0, 0, 8))


def test_a_wrong_local_case_stops_the_release():
    with pytest.raises(release.Stop, match=r"1 wrong case\(s\)[\s\S]*l0 \(local server: rc4\): detail"):
        release.run_live_selftest(["nca_ncs2"], lambda _: _cases(15, 0, 1, "FAIL"))
