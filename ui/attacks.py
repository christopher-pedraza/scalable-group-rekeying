"""The attack games of games.py, and the event scripts of broken-scheme mode.

Every game gets a disposable copy of the session, replayed from its log, because a
forgery game changes the group it is given.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from typing import Any

from scalable_group_rekeying.games import (
    GameResult,
    collusion,
    forged_rekey,
    leaked_key,
)
from scalable_group_rekeying.types import Epoch, MemberId, to_jsonable
from ui.session import (
    ApiError,
    Json,
    LogEntry,
    Session,
    Setup,
    check_size,
    describe,
    replay,
    require_int,
)

GAMES = ("collusion", "forged_rekey", "leaked_key")


def _prepare(
    name: str, params: Mapping[str, Any]
) -> Callable[[Setup, Sequence[LogEntry]], GameResult]:
    """Checks the request and returns the game, ready to run on a copy."""
    if name == "collusion":
        raw = params.get("coalition")
        if not isinstance(raw, list) or not raw:
            raise ApiError("choose the members who collude")
        coalition = sorted(
            {MemberId(require_int({"member": m}, "member", 1, 2**53)) for m in raw}
        )

        def run_collusion(setup: Setup, log: Sequence[LogEntry]) -> GameResult:
            copy = replay(setup, log)
            rings = [copy.scheme.keyring(m) for m in _known(copy.epochs, coalition)]
            return collusion(rings, copy.transcript, copy.epochs, copy.scheme.config.dh)

        return run_collusion
    if name == "forged_rekey":
        attacker = MemberId(require_int(params, "attacker", 1, 2**53))
        victim = MemberId(require_int(params, "victim", 1, 2**53))

        def run_forgery(setup: Setup, log: Sequence[LogEntry]) -> GameResult:
            copy = replay(setup, log)
            check_size(setup.scheme, len(copy.scheme.members()) + 1)  # it joins one
            return forged_rekey(copy.scheme, attacker, victim)

        return run_forgery
    if name == "leaked_key":
        epoch = Epoch(require_int(params, "epoch", 0, 2**53))

        def run_leak(setup: Setup, log: Sequence[LogEntry]) -> GameResult:
            copy = replay(setup, log)
            return leaked_key(
                copy.transcript, copy.epochs, epoch, copy.scheme.config.dh
            )

        return run_leak
    raise ApiError(f"unknown game, choose from {', '.join(GAMES)}")


def _known(epochs: Sequence[Any], coalition: list[MemberId]) -> list[MemberId]:
    """The coalition, if all of it has been in the group."""
    ever = frozenset().union(*(record.members for record in epochs))
    for member in coalition:
        if member not in ever:
            raise ApiError(f"u{member} has never been a member")
    return coalition


def play(setup: Setup, log: Sequence[LogEntry], params: Mapping[str, Any]) -> Json:
    """Plays one game twice, with signing on and with signing off."""
    name = params.get("name")
    if not isinstance(name, str):
        raise ApiError("name the game")
    game = _prepare(name, params)
    runs = []
    for sign in (True, False):
        run: Json = {"sign": sign, "current": sign == setup.sign}
        try:
            run["result"] = to_jsonable(game(replace(setup, sign=sign), log))
        except (ValueError, NotImplementedError, ApiError) as error:
            run["error"] = describe(error)  # ValueError: the game cannot be played
        runs.append(run)
    return {"name": name, "runs": runs}


# ---------- broken-scheme mode ----------


def script_events(session: Session, script: Sequence[Sequence[Any]]) -> None:
    """Applies a script one event at a time. In it, "new" is an unused id and
    "joined" the last id the script made."""
    joined: MemberId | None = None
    for kind, who in script:
        if who == "new":
            joined = session.next_id()
            member = joined
        elif who == "joined":
            if joined is None:
                raise ApiError('"joined" needs an earlier "new" in the script')
            member = joined
        else:
            member = who
        events = session.parse_events([{"kind": kind, "member": member}])
        session.apply(events, grouped=False)


def fault_script(scripts: Mapping[str, Any], fault: str) -> Json:
    """The script for a fault from ui/data/faults.json, or the default one."""
    script = scripts.get(fault, scripts.get("default"))
    if not isinstance(script, dict) or not isinstance(script.get("events"), list):
        raise ApiError(f"ui/data/faults.json has no script for {fault}", 500)
    return script


def fault_leak(session: Session, script: Mapping[str, Any]) -> Json | None:
    """The leaked-key game, for scripts that ask for it: some faults expose nothing
    to a person's own keys, and the damage shows only when a key leaks."""
    if "leaked_epoch" not in script:
        return None
    return play(
        session.setup,
        session.log,
        {"name": "leaked_key", "epoch": script["leaked_epoch"]},
    )
