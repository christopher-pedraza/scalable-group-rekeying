"""Guided scenarios, loaded from the JSON files in ui/data/scenarios/.

A step is reached by starting the scenario's group again and running the actions of
every step up to it, so "previous" is exact. Games run only for the step shown.
"""

import json
from pathlib import Path
from typing import Any

from scalable_group_rekeying.types import MemberId
from ui import attacks
from ui.session import (
    ApiError,
    Json,
    Session,
    Setup,
    require_bool,
    require_int,
)

ACTIONS = ("events", "queue", "apply_queue", "send", "game")


def load_all(directory: Path) -> list[Json]:
    """Every scenario file, in file-name order. Broken ones are listed with why."""
    scenarios = []
    for path in sorted(directory.glob("*.json")):
        try:
            scenarios.append(_load(path))
        except (OSError, ValueError, ApiError) as error:
            scenarios.append(
                {"id": path.stem, "title": path.name, "error": str(error), "steps": []}
            )
    return scenarios


def _load(path: Path) -> Json:
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or not isinstance(data.get("title"), str):
        raise ApiError("a scenario needs a title")
    steps = data.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ApiError("a scenario needs steps")
    for step in steps:
        if not isinstance(step, dict) or not isinstance(step.get("caption"), str):
            raise ApiError("every step needs a caption")
        for action in step.get("actions", []):
            named = [k for k in ACTIONS if isinstance(action, dict) and k in action]
            if len(named) != 1:
                raise ApiError(f"each action needs one of {', '.join(ACTIONS)}")
    Setup.from_json(data.get("setup", {}))
    return {
        "id": path.stem,
        "title": data["title"],
        "setup": data.get("setup", {}),
        "steps": steps,
    }


def _run_action(session: Session, action: dict[str, Any]) -> None:
    if "events" in action:
        events = session.parse_events(action["events"])
        session.apply(events, require_bool(action, "grouped"))
    elif "queue" in action:
        session.add_to_queue(session.parse_events(action["queue"]))
    elif "apply_queue" in action:
        session.apply_queue(require_bool(action["apply_queue"], "grouped"))
    elif "send" in action:
        send = action["send"]
        sender = MemberId(require_int(send, "sender", 1, 2**53))
        session.send(sender, str(send.get("text", "")))


def run_to(session_id: int, scenario: Json, step: int) -> tuple[Session, list[Json]]:
    """A new session at the given step, and the results of that step's games."""
    steps = scenario["steps"]
    if not 0 <= step < len(steps):
        raise ApiError(f"the scenario has {len(steps)} steps")
    session = Session(session_id, Setup.from_json(scenario["setup"]))
    games: list[Json] = []
    for number, current in enumerate(steps[: step + 1]):
        for action in current.get("actions", []):
            if "game" not in action:
                _run_action(session, action)
            elif number == step:
                games.append(attacks.play(session.setup, session.log, action["game"]))
    return session, games
