"""Runs the experiments as subprocesses and reads their result files.

The commands are a fixed list built here. The browser chooses one by name and sends no
command, argument or path.
"""

import json
import os
import signal
import subprocess
import sys
import threading
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path

from ui.session import ApiError, Json

ROOT = Path(__file__).resolve().parent.parent
EXPERIMENTS = (
    "exp1_scaling",
    "exp2_degree",
    "exp3_batch",
    "exp4_secrecy",
    "exp5_collusion",
    "exp6_forgery",
    "exp7_leaked_key",
    "run_all",
)
MAX_LINES = 20_000
KILL_AFTER = 3.0  # seconds between asking a run to stop and killing it


def results_folder() -> Path:
    """Where common.save_results() writes. Imported late, so an unfinished
    experiments package cannot stop the UI from starting."""
    try:
        from experiments import common
    except (ImportError, SyntaxError):
        return ROOT / "results"
    return common.RESULTS_DIR


def default_commands() -> dict[str, list[str]]:
    """Each experiment with this server's own Python, which is what
    `uv run python -m experiments.<name>` runs, without needing uv or a network."""
    return {
        name: [sys.executable, "-u", "-m", f"experiments.{name}"]
        for name in EXPERIMENTS
    }


class Jobs:
    """One experiment run at a time, with its output kept for polling."""

    def __init__(
        self,
        commands: Mapping[str, Sequence[str]] | None = None,
        results_dir: Path | None = None,
    ) -> None:
        self.commands = dict(commands or default_commands())
        self.results_dir = results_dir or results_folder()
        self._lock = threading.Lock()
        self._process: subprocess.Popen[str] | None = None
        self._lines: list[str] = []
        self._run = 0
        self._name: str | None = None
        self._returncode: int | None = None
        self._cancelled = False
        self._started: str | None = None

    def listing(self) -> Json:
        with self._lock:
            job = self._status()
        return {
            "experiments": [
                {
                    "name": name,
                    "command": " ".join(command),
                    "same_as": f"uv run python -m experiments.{name}",
                    "result": self._file(name),
                }
                for name, command in self.commands.items()
            ],
            "job": job,
        }

    def start(self, name: str) -> Json:
        if name not in self.commands:
            raise ApiError("unknown experiment")
        with self._lock:
            if self._process is not None:
                raise ApiError("an experiment is already running", 409)
            self._run += 1
            self._name = name
            self._returncode = None
            self._cancelled = False
            self._started = datetime.now().isoformat(sep=" ", timespec="seconds")
            self._lines = []
            self._process = subprocess.Popen(
                list(self.commands[name]),
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                env={**os.environ, "PYTHONUNBUFFERED": "1"},
                start_new_session=True,  # so cancel reaches any child processes
            )
            threading.Thread(
                target=self._follow, args=(self._process,), daemon=True
            ).start()
            return self._status()

    def cancel(self) -> Json:
        with self._lock:
            process = self._process
            if process is None:
                raise ApiError("nothing is running", 409)
            self._cancelled = True
        self._signal(process, signal.SIGTERM)
        timer = threading.Timer(KILL_AFTER, self._signal, (process, signal.SIGKILL))
        timer.daemon = True
        timer.start()
        with self._lock:
            return self._status()

    def output(self, offset: int) -> Json:
        """The lines from offset on, and where to continue."""
        with self._lock:
            lines = self._lines[offset:]
            return {**self._status(), "lines": lines, "next": offset + len(lines)}

    def results(self, name: str) -> Json:
        """The rows of an experiment's result file, if it has written one."""
        if name not in self.commands:
            raise ApiError("unknown experiment")
        info = self._file(name)
        if info is None:
            return {"name": name, "rows": None}
        try:
            rows = json.loads(Path(info["path"]).read_text())
        except (OSError, ValueError):
            raise ApiError(
                "the result file cannot be read (is it still being written?)", 409
            ) from None
        return {"name": name, "rows": rows, **info}

    def close(self) -> None:
        """Stops a run when the server stops."""
        with self._lock:
            process = self._process
        if process is not None:
            self._signal(process, signal.SIGKILL)

    # ---- internals ----

    def _file(self, name: str) -> Json | None:
        path = self.results_dir / f"{name}.json"
        try:
            modified = path.stat().st_mtime
        except OSError:
            return None
        written = datetime.fromtimestamp(modified).isoformat(" ", "seconds")
        return {"path": str(path), "written": written}

    def _status(self) -> Json:
        return {
            "run": self._run,
            "name": self._name,
            "running": self._process is not None,
            "returncode": self._returncode,
            "cancelled": self._cancelled,
            "started": self._started,
        }

    def _follow(self, process: "subprocess.Popen[str]") -> None:
        assert process.stdout is not None
        with process.stdout:
            for line in process.stdout:
                with self._lock:
                    if len(self._lines) < MAX_LINES:
                        self._lines.append(line.rstrip("\n"))
        code = process.wait()
        with self._lock:
            self._returncode = code
            self._process = None

    @staticmethod
    def _signal(process: "subprocess.Popen[str]", number: signal.Signals) -> None:
        if process.poll() is not None:
            return
        try:
            os.killpg(process.pid, number)
        except (OSError, AttributeError):  # already gone, or no process groups
            process.kill()
