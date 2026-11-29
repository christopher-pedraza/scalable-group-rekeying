"""The HTTP side: serves the page and the JSON API on 127.0.0.1 only.

Routes live in ui/api.py. Static files are a fixed set, read from ui/static/.
"""

import json
import sys
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from ui.api import App
from ui.session import ApiError, describe

HOST = "127.0.0.1"
STATIC_DIR = Path(__file__).resolve().parent / "static"
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
}
MAX_BODY = 2 * 1024 * 1024
CSP = "default-src 'self'; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'"


def static_files() -> dict[str, Path]:
    """URL path to file, for every page file. Nothing else can be fetched."""
    files = {
        "/" + path.relative_to(STATIC_DIR).as_posix(): path
        for path in STATIC_DIR.rglob("*")
        if path.is_file() and path.suffix in CONTENT_TYPES
    }
    files["/"] = STATIC_DIR / "index.html"
    return files


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64  # the page asks for all its scripts at once

    def __init__(self, port: int, app: App) -> None:
        self.app = app  # first: a failed bind calls server_close()
        super().__init__((HOST, port), Handler)
        self.static = static_files()
        bound = self.server_address[1]
        self.url = f"http://{HOST}:{bound}/"
        # The names this server answers to. Refusing any other keeps a web page
        # that points its own domain at 127.0.0.1 away from the API
        self.hosts = {f"{HOST}:{bound}", f"localhost:{bound}"}

    def server_close(self) -> None:
        self.app.jobs.close()
        super().server_close()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A browser that closes the connection early is not worth a traceback."""
        if not isinstance(sys.exception(), ConnectionError):
            super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    server: Server
    protocol_version = "HTTP/1.1"
    timeout = 60  # seconds a connection may stay silent

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        if not self._local():
            return
        if url.path.startswith("/api/"):
            route = self.server.app.get.get(url.path)
            query = dict(parse_qsl(url.query))
            self._call(route, query)
            return
        path = self.server.static.get(url.path)
        if path is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        self._send(HTTPStatus.OK, CONTENT_TYPES[path.suffix], path.read_bytes())

    def do_POST(self) -> None:
        url = urlsplit(self.path)
        if not self._local():
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin.removeprefix("http://") not in (
            self.server.hosts
        ):
            self._refuse(HTTPStatus.FORBIDDEN, "wrong origin")
            return
        # A page from another site cannot send this type without asking first
        if self.headers.get_content_type() != "application/json":
            self._refuse(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "send application/json")
            return
        length = self.headers.get("Content-Length", "")
        if not (length.isascii() and length.isdigit() and int(length) <= MAX_BODY):
            self._refuse(HTTPStatus.BAD_REQUEST, "bad or too large request body")
            return
        try:
            body = json.loads(self.rfile.read(int(length)) or b"{}")
        except (ValueError, RecursionError):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "the body is not JSON"})
            return
        if not isinstance(body, dict):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "send a JSON object"})
            return
        self._call(self.server.app.post.get(url.path), body)

    def _local(self) -> bool:
        if self.headers.get("Host") in self.server.hosts:
            return True
        self._refuse(HTTPStatus.FORBIDDEN, "wrong host")
        return False

    def _call(self, route: Any, fields: dict[str, Any]) -> None:
        if route is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "no such route"})
            return
        try:
            data = self._encode(route(fields))
        except ApiError as error:
            self._failed(error.status, error)
        except NotImplementedError as error:
            self._failed(HTTPStatus.NOT_IMPLEMENTED, error)
        except ValueError as error:  # the core refusing an invalid action
            self._failed(HTTPStatus.BAD_REQUEST, error)
        except Exception as error:
            traceback.print_exc()
            self._failed(HTTPStatus.INTERNAL_SERVER_ERROR, error)
        else:
            self._send(HTTPStatus.OK, "application/json", data)

    def _failed(self, status: int, error: Exception) -> None:
        """An error answer. It carries the state too, as a failed action may still
        have changed it (part of a bulk action, or a broken session)."""
        body: dict[str, Any] = {"error": describe(error)}
        if self.command == "POST":
            try:
                body["state"] = self.server.app.state({})
            except Exception:
                traceback.print_exc()
        self._json(status, body)

    def _refuse(self, status: int, message: str) -> None:
        """Answers without reading the body, so the connection cannot be reused."""
        self.close_connection = True
        self._json(status, {"error": message})

    @staticmethod
    def _encode(body: object) -> bytes:
        return json.dumps(body, allow_nan=False).encode()

    def _json(self, status: int, body: object) -> None:
        self._send(status, "application/json", self._encode(body))

    def _send(self, status: int, content_type: str, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", CSP)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:
        """Quiet: the terminal is for the address and for tracebacks."""


def make_server(port: int, app: App | None = None) -> Server:
    """A server bound to 127.0.0.1. Port 0 picks a free one."""
    return Server(port, app or App())
