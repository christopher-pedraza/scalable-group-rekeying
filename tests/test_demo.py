"""The entry point and its options. No browser is ever opened."""

import json
import queue
import signal
import subprocess
import sys
import threading
import urllib.request
import webbrowser
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import demo
from ui.server import Server, make_server

ROOT = Path(demo.__file__).parent


@pytest.fixture
def opened(monkeypatch: pytest.MonkeyPatch) -> "queue.Queue[str]":
    """Replaces the browser and reports the addresses it was asked to open."""
    seen: queue.Queue[str] = queue.Queue()

    def fake(url: str) -> bool:
        seen.put(url)
        return True

    monkeypatch.setattr(webbrowser, "open", fake)
    monkeypatch.setattr(demo, "has_display", lambda: True)
    return seen


def stop_after(
    monkeypatch: pytest.MonkeyPatch, wait: threading.Event | None = None
) -> list[str]:
    """Makes the server return as if Ctrl+C was pressed, and notes its address."""
    served: list[str] = []

    def serve(self: Server, poll_interval: float = 0.5) -> None:
        served.append(self.url)
        if wait is not None:
            wait.wait(5)
        raise KeyboardInterrupt

    monkeypatch.setattr(Server, "serve_forever", serve)
    return served


def test_defaults() -> None:
    args = demo.parse_args([])

    assert args.port == demo.DEFAULT_PORT and args.no_browser is False


@pytest.mark.parametrize(
    "argv", [["--port", "-1"], ["--port", "70000"], ["--port", "x"], ["--run"]]
)
def test_bad_options_are_refused(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        demo.parse_args(argv)

    assert stopped.value.code == 2


def test_opens_the_browser_at_the_address(
    monkeypatch: pytest.MonkeyPatch,
    opened: "queue.Queue[str]",
    capsys: pytest.CaptureFixture[str],
) -> None:
    done = threading.Event()
    real = webbrowser.open

    def fake(url: str) -> bool:
        result = real(url)
        done.set()
        return result

    monkeypatch.setattr(webbrowser, "open", fake)
    served = stop_after(monkeypatch, done)

    assert demo.main(["--port", "0"]) == 0

    assert opened.get(timeout=5) == served[0]
    assert served[0].startswith("http://127.0.0.1:")
    assert served[0] in capsys.readouterr().out


def test_no_browser_only_prints_the_address(
    monkeypatch: pytest.MonkeyPatch,
    opened: "queue.Queue[str]",
    capsys: pytest.CaptureFixture[str],
) -> None:
    served = stop_after(monkeypatch)

    assert demo.main(["--port", "0", "--no-browser"]) == 0

    assert opened.empty()
    assert served[0] in capsys.readouterr().out


@pytest.mark.parametrize("failure", ["refused", "error", "no display"])
def test_without_a_browser_it_says_so(
    failure: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fake(url: str) -> bool:
        if failure == "error":
            raise webbrowser.Error("none")
        assert failure != "no display", "must not be called without a display"
        return False

    monkeypatch.setattr(webbrowser, "open", fake)
    monkeypatch.setattr(demo, "has_display", lambda: failure != "no display")

    demo.open_browser("http://127.0.0.1:1/")

    assert "visit the address above" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("platform", "environment", "expected"),
    [
        ("linux", {}, False),
        ("linux", {"DISPLAY": ":0"}, True),
        ("linux", {"WAYLAND_DISPLAY": "wayland-0"}, True),
        ("darwin", {}, True),
        ("win32", {}, True),
    ],
)
def test_detects_a_graphical_session(
    platform: str,
    environment: dict[str, str],
    expected: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", platform)
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "BROWSER"):
        monkeypatch.delenv(name, raising=False)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)

    assert demo.has_display() is expected


def test_a_busy_port_is_explained(capsys: pytest.CaptureFixture[str]) -> None:
    busy = make_server(0)
    try:
        status = demo.main(["--port", str(busy.server_address[1]), "--no-browser"])
    finally:
        busy.server_close()

    assert status == 1
    assert "--port" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="sends SIGINT")
def test_the_script_serves_until_interrupted() -> None:
    process = subprocess.Popen(
        [sys.executable, "demo.py", "--port", "0", "--no-browser"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stdout is not None
        line = process.stdout.readline()
        url = line.split()[2]
        with urllib.request.urlopen(f"{url}api/meta", timeout=20) as response:
            names = [s["name"] for s in json.load(response)["schemes"]]
        process.send_signal(signal.SIGINT)
        out, errors = process.communicate(timeout=20)
    finally:
        process.kill()

    assert names == ["star", "lkh", "tgdh"]
    assert process.returncode == 0, errors
    assert "Stopped." in out and errors == ""
