"""Closing a connection leaves no task behind.

A close that never finished used to keep waiting behind `asyncio.shield`, as a task nothing
held. The garbage collector destroyed it later, still pending, and asyncio printed "Task was
destroyed but it is pending!" (seen three times in the NCS-2 live self-test of 0.7.2). The
tests collect garbage before the event loop ends, so such a task is destroyed while the
warning can be seen, and fail on the warning.
"""
from __future__ import annotations

import asyncio
import gc
import logging

import pytest
from local_tls import scripted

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


def test_a_close_that_finishes_is_not_aborted(caplog):
    writer = _Writer(0.01)
    with caplog.at_level(logging.ERROR, logger="asyncio"):
        asyncio.run(close_quietly(writer, timeout=1.0))
        gc.collect()
    assert not writer.transport.aborted
    assert _left_behind(caplog) == []


def test_a_cancelled_close_does_not_raise_and_leaves_no_task(caplog):
    writer = _Writer(None)

    async def go():
        before = asyncio.all_tasks()
        closing = asyncio.create_task(close_quietly(writer, timeout=10.0))
        await asyncio.sleep(0.05)
        closing.cancel()
        await closing
        return await _left_running(before)

    with caplog.at_level(logging.ERROR, logger="asyncio"):
        pending = asyncio.run(go())
        gc.collect()
    assert pending == []
    assert _left_behind(caplog) == []
    assert writer.transport.aborted


@pytest.mark.parametrize("step", ["silent", "reset"])
def test_a_tls_handshake_that_got_no_answer_leaves_no_task(step, caplog):
    # The case from the live self-test: the strict handshake times out (or is reset), and the
    # stream it was on is closed afterwards. That close never finishes by itself.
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
    assert finding.not_testable_reason in ("timeout", "connection_reset")
    assert pending == []
    assert _left_behind(caplog) == []
