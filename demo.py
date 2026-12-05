"""The entry point: starts the demo UI and opens it in a browser.

    ./run.sh [--port PORT] [--no-browser] [--live]

Everything it shows comes from the code in src/. See ui/README.md.
"""

import argparse
import os
import sys
import threading
import webbrowser
from collections.abc import Sequence

from ui.server import HOST, make_server

DEFAULT_PORT = 8137


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Demo UI for group rekeying.")
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"port on {HOST} (default {DEFAULT_PORT}; 0 picks a free one)",
    )
    parser.add_argument(
        "--no-browser", action="store_true", help="only print the address"
    )
    parser.add_argument(
        "--live", action="store_true", help="open the live experiments page"
    )
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("--port must be from 0 to 65535")
    return args


def has_display() -> bool:
    """False on a Linux machine without a graphical session, where webbrowser could
    start a text browser inside this terminal."""
    if not sys.platform.startswith("linux"):
        return True
    return any(os.environ.get(v) for v in ("DISPLAY", "WAYLAND_DISPLAY", "BROWSER"))


def open_browser(url: str) -> None:
    try:
        opened = has_display() and webbrowser.open(url)
    except webbrowser.Error:
        opened = False
    if not opened:
        print("No browser to open: visit the address above.", flush=True)


def run_ui(port: int, browser: bool, live: bool = False) -> int:
    """Serves the UI until Ctrl+C. Returns the exit status."""
    try:
        server = make_server(port)
    except OSError as error:
        print(
            f"Cannot listen on {HOST}:{port} ({error.strerror}). Try --port 0.",
            file=sys.stderr,
        )
        return 1
    print(f"Demo UI: {server.url}  (Ctrl+C stops it)", flush=True)
    print(f"Live experiments: {server.url}live.html", flush=True)
    url = f"{server.url}live.html" if live else server.url
    if browser:  # in a thread, so a slow browser never delays serving
        threading.Thread(target=open_browser, args=(url,), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    return run_ui(args.port, browser=not args.no_browser, live=args.live)


if __name__ == "__main__":
    sys.exit(main())
