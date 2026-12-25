"""A --timeout longer than the 60 seconds asyncio gives a TLS handshake on its own.

Nothing here waits 60 seconds: asyncio's limit is made short, and the scan's timeout is longer than
it. Nothing leaves the machine.
"""
import asyncio
import contextlib
import logging
import ssl
import time

import pytest
from local_tls import LocalServer, make_identity, scripted

from pqc_scan import domain_probe
from pqc_scan.models import Target
from pqc_scan.parsers import RuleEngine
from pqc_scan.probes import ProbeContext, run_probe

LIMIT, TIMEOUT = 0.4, 1.5


@pytest.fixture(autouse=True)
def _short_limit(monkeypatch):
    monkeypatch.setattr("asyncio.constants.SSL_HANDSHAKE_TIMEOUT", LIMIT)
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


async def _scan(port: int, protocol: str = "tls", timeout: float = TIMEOUT):
    return await run_probe(Target(hostname="127.0.0.1", port=port, protocol=protocol),
                           ProbeContext(engine=RuleEngine("asd_ism"), timeout=timeout))


async def _silent(reader, writer):
    with contextlib.suppress(OSError):
        while await reader.read(4096):
            pass
    writer.close()


async def _silent_after_starttls(reader, writer):
    for reply in (b"220 mail.example ESMTP\r\n", b"250 STARTTLS\r\n", b"220 go ahead\r\n"):
        writer.write(reply)
        if not reply.startswith(b"220 go"):
            await reader.readuntil(b"\r\n")
    await _silent(reader, writer)


@pytest.mark.parametrize("protocol, handler", [("tls", _silent), ("starttls:smtp", _silent_after_starttls)])
def test_a_silent_server_is_waited_for_and_reads_as_a_timeout(protocol, handler):
    async def go():
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        started = time.monotonic()
        try:
            return await _scan(server.sockets[0].getsockname()[1], protocol), time.monotonic() - started
        finally:
            server.close()

    row, took = asyncio.run(go())
    assert row.not_testable_reason == "timeout", row.handshake_errors
    assert row.handshake_errors == [f"timed out after {TIMEOUT}s during TLS handshake"]
    assert took >= TIMEOUT - 0.1


def test_a_silent_answer_to_the_permissive_handshake_is_a_timeout():
    row, seen = scripted(["alert", "alert", "silent"], _scan)
    assert seen == ["alert", "alert", "silent"] and row.not_testable_reason == "timeout"
    assert row.handshake_errors[0] == f"timed out after {TIMEOUT}s during legacy TLS fallback"


def test_a_server_slower_than_asyncios_limit_is_read_and_its_certificate_judged(tmp_path):
    """The first handshake and the one that validates the certificate."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*make_identity(tmp_path))
    server = LocalServer(context)
    serve = server._serve

    def slow(connection):
        time.sleep(LIMIT * 2)
        serve(connection)

    server._serve = slow
    try:
        row = asyncio.run(_scan(server.port, timeout=3))
    finally:
        server.close()
    assert row.tls_version == "TLSv1.3" and row.not_testable_reason is None
    assert "certificate_validation_not_observed" not in row.observations, row.handshake_errors
    assert "self_signed" in row.validation_failures


@pytest.mark.parametrize("fetch", [domain_probe._fetch_hsts, domain_probe._fetch_mta_sts_policy])
def test_the_pages_of_a_domain_have_the_whole_timeout_too(monkeypatch, fetch):
    given = []

    async def open_connection(*args, **kwargs):
        given.append(kwargs)
        raise OSError("not here")

    monkeypatch.setattr(domain_probe.asyncio, "open_connection", open_connection)
    asyncio.run(fetch("example.com", 90.0))
    assert len(given) == 1 and given[0]["ssl_handshake_timeout"] > 90


def test_a_connection_that_is_cut_is_still_a_reset():
    row, _ = scripted(["reset"], _scan)
    assert row.not_testable_reason == "connection_reset"
