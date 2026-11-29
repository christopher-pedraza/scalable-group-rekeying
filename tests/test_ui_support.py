"""Shared by the UI tests: a real server on a free port and a small HTTP client.
Holds no tests of its own."""

import json
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ui.api import App
from ui.server import Server, make_server


class Client:
    """Calls the API over HTTP and keeps every response body."""

    def __init__(self, server: Server) -> None:
        self.server = server
        self.bodies: list[str] = []

    @property
    def app(self) -> App:
        return self.server.app

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        port = self.server.server_address[1]
        connection = HTTPConnection("127.0.0.1", port, timeout=60)
        try:
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            text = response.read().decode()
        finally:
            connection.close()
        self.bodies.append(text)
        return response.status, text

    def get(self, path: str) -> tuple[int, Any]:
        status, text = self.request("GET", path)
        return status, json.loads(text)

    def post(self, path: str, body: object = None) -> tuple[int, Any]:
        data = json.dumps({} if body is None else body).encode()
        status, text = self.request(
            "POST", path, data, {"Content-Type": "application/json"}
        )
        return status, json.loads(text)

    def ok(self, path: str, body: object = None) -> Any:
        """A GET, or a POST if there is a body, that must succeed."""
        status, result = self.get(path) if body is None else self.post(path, body)
        assert status == 200, (path, status, result)
        return result

    def events(self, *events: tuple[str, int], grouped: bool = False) -> Any:
        listed = [{"kind": kind, "member": member} for kind, member in events]
        return self.ok("/api/event", {"events": listed, "grouped": grouped})


@contextmanager
def running(app: App | None = None) -> Iterator[Client]:
    server = make_server(0, app)
    # a short poll interval, so that stopping a server does not take half a second
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        yield Client(server)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
