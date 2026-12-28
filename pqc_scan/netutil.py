"""Small networking helpers shared by every probe.

Kept in its own module rather than on the TLS collector so that tls_probe and domain_probe can
use it without importing the collector, which would be a cycle.
"""
from __future__ import annotations

import asyncio
import contextlib
import errno
import socket
from collections.abc import AsyncIterator


def handshake_limit(timeout: float) -> float:
    """What asyncio may wait for a TLS handshake that has `timeout` to finish.

    Its own limit is 60 seconds, and it reports one that runs out as an aborted connection. So a
    longer --timeout was cut short, and a silent server read as one that cut the connection. A
    second more than the timeout, so that the timeout always ends first."""
    return timeout + 1


@contextlib.asynccontextmanager
async def time_limit(seconds: float) -> AsyncIterator[None]:
    """`async with time_limit(seconds):` ends the block with TimeoutError when the time is up.

    Not asyncio.wait_for: before Python 3.12 it runs the work in a task of its own, and a cancel that
    arrives just as that task finishes is dropped. Ctrl+C is such a cancel, so the scan went on.
    With no time at all the block does not start, as with wait_for; asyncio.timeout would start it."""
    if seconds <= 0:
        await asyncio.sleep(0)      # so that a limit around this one that is over too ends first, as before
        raise TimeoutError
    async with asyncio.timeout(seconds):
        yield


def _tls_never_came_up(writer: asyncio.StreamWriter) -> bool:
    """The stream was handed to TLS and TLS never came up. `start_tls` gives the connection
    to a TLS layer and gives the stream the TLS transport only once the handshake is done;
    when it fails, the stream keeps the bare connection, which no longer reports to it."""
    try:
        return not isinstance(writer.transport.get_protocol(), asyncio.StreamReaderProtocol)
    except Exception:
        return False


def peer_address(writer: asyncio.StreamWriter) -> str | None:
    """The IP address at the other end of a connection: where it went, whatever a name says."""
    peer = writer.get_extra_info("peername")
    return str(peer[0]) if isinstance(peer, tuple) and peer else None


def own_address(writer: asyncio.StreamWriter) -> str | None:
    """The IP address at this end of a connection."""
    own = writer.get_extra_info("sockname")
    return str(own[0]) if isinstance(own, tuple) and own else None


def has_address(address: str) -> bool:
    """Does this machine have this IP address, on any interface? The system lets a socket be bound
    to an address of its own only. Nothing is sent. Where it cannot be told the answer is yes, as
    it is for every address where the system is set to bind any (Linux: ip_nonlocal_bind)."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.bind((address, 0))
    except OSError as error:
        return error.errno not in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT)
    return True


async def close_quietly(writer: asyncio.StreamWriter | None, timeout: float = 2.0) -> None:
    """Close a stream without letting the close itself hang the scan.

    `wait_closed()` waits for the transport to finish, and against a peer that accepted the
    connection and then went silent mid-handshake it never finishes - so a tidy-up in a
    finally block becomes an unbounded hang, which is worse than the leak it was fixing. A
    hostile server test found exactly that. So a normal close has `timeout` seconds; one
    that does not finish in time is cut: the wait is cancelled and the connection aborted.
    The wait used to run behind `asyncio.shield`, which left it running as a task that
    nothing held, until the garbage collector destroyed it while still pending ("Task was
    destroyed but it is pending!").

    A stream that was handed to TLS, where TLS never came up (the handshake timed out, was
    reset or failed), is aborted at once: its close can never finish, because the stream is
    never told the connection is gone, so waiting for it only cost `timeout` seconds.

    Teardown never changes what was measured, so every failure of the close is discarded, and so
    is its own time running out. A cancel is not one of them: Ctrl+C, or a time limit around this
    call that ends, aborts the connection and then goes on to the caller. It used to be
    discarded too, and the scan went on.

    So close outside the time limit an answer was read under. Inside it, a limit that ends during
    the close throws the answer away.
    """
    if writer is None:
        return
    if _tls_never_came_up(writer):
        with contextlib.suppress(Exception):
            writer.transport.abort()
        return
    closed = False
    try:
        writer.close()
        async with asyncio.timeout(timeout):
            await writer.wait_closed()
        closed = True
    except asyncio.CancelledError:
        # A stream whose close was cut before raises this as well, and then nobody asked to stop.
        task = asyncio.current_task()
        if task is None or task.cancelling():
            raise
    except Exception:
        pass
    finally:
        if not closed:
            with contextlib.suppress(Exception):
                writer.transport.abort()


async def close_all(opened: list[asyncio.StreamWriter], timeout: float = 2.0) -> None:
    """Close what a probe opened and left to its caller, and empty the list.

    For a probe that runs inside a time limit of its caller: the caller keeps the answer first,
    and a limit that ends during the close then has nothing to throw away."""
    while opened:
        await close_quietly(opened.pop(), timeout)
