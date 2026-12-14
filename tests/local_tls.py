"""A real TLS server on 127.0.0.1 for tests. Nothing leaves the machine.

A blocking server on threads, not asyncio's: when a handshake fails, asyncio's server drops
the connection without sending the alert, and real servers send it. OpenSSL writing straight
to the socket does what they do.
"""
import asyncio
import contextlib
import socket
import ssl
import threading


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
