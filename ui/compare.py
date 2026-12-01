"""Applies one session's events to every scheme, and previews batch costs.

Each scheme runs on its own fresh Simulator with the same seed and events. Costs are
the RekeyOutcome.cost rows, added up per field only: symmetric and public-key counts
are never added to each other.
"""

from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from scalable_group_rekeying.scheme import RekeyOutcome, make_scheme
from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.types import EventCost, Fault
from ui.session import (
    SCHEMES,
    ApiError,
    Change,
    Json,
    LogEntry,
    Setup,
    check_growth,
    check_size,
    describe,
    how_applied,
    plan_batches,
    replay,
)
from ui.views import snapshot_json

# EventCost fields that can be added over several epochs
SUMMED = (
    "messages_multicast",
    "messages_unicast",
    "wraps",
    "key_encryptions",
    "unwraps",
    "bytes_on_wire",
    "modexp_total",
    "modexp_serial",
)


def total(costs: Sequence[EventCost]) -> Json:
    """Each counter added over the epochs; the height after the last one."""
    row: Json = {name: sum(getattr(c, name) for c in costs) for name in SUMMED}
    row["height"] = costs[-1].height if costs else None
    row["epochs"] = len(costs)
    return row


def _label(change: Change) -> str:
    events = change.events
    if len(events) == 1:
        return f"{events[0].kind} u{events[0].member}"
    names = ", ".join(f"{e.kind} u{e.member}" for e in events[:3])
    return names if len(events) <= 3 else f"{len(events)} events"


def _apply(simulator: Simulator, change: Change) -> tuple[list[RekeyOutcome], str]:
    supports_batch = simulator.scheme.supports_batch
    check_growth(
        simulator.scheme.name, len(simulator.epochs[-1].members), change.events
    )
    outcomes = [simulator.apply(b) for b in plan_batches(change, supports_batch)]
    return outcomes, how_applied(change, supports_batch)


def _run_scheme(setup: Setup, changes: Sequence[Change]) -> Json:
    """One scheme through all the changes. Stops at the first error and says why."""
    result: Json = {"scheme": setup.scheme, "rows": []}
    try:
        scheme = make_scheme(setup.scheme, setup.config())
        result["supports_batch"] = scheme.supports_batch
        check_size(setup.scheme, setup.n)
        simulator = Simulator(scheme)
        outcome = simulator.init(setup.members())
    except Exception as error:
        result["error"] = describe(error)
        return result
    result["init"] = total([outcome.cost])
    for change in changes:
        try:
            outcomes, mode = _apply(simulator, change)
        except Exception as error:
            result["error"] = f"stopped at '{_label(change)}': {describe(error)}"
            break
        result["rows"].append({"mode": mode, "cost": total([o.cost for o in outcomes])})
    else:
        try:
            result["snapshot"] = snapshot_json(simulator.scheme.snapshot())
        except Exception as error:
            result["snapshot_error"] = describe(error)
    return result


def compare(setup: Setup, log: Sequence[LogEntry]) -> Json:
    """The session's events on Star, LKH and TGDH. Faults are per scheme, so the
    comparison runs without any."""
    changes = [entry for entry in log if isinstance(entry, Change)]
    return {
        "setup": setup.to_json(),
        "labels": [_label(c) for c in changes],
        "schemes": [
            _run_scheme(replace(setup, scheme=name, fault=Fault.NONE), changes)
            for name in SCHEMES
        ],
    }


def preview(setup: Setup, log: Sequence[LogEntry], change: Change) -> Json:
    """The cost of the same events as one batch and one at a time, each on a copy of
    the session."""
    result: Json = {}
    supports_batch = make_scheme(setup.scheme, setup.config()).supports_batch
    for name, grouped in (("batch", True), ("single", False)):
        if grouped and not supports_batch:
            result[name] = {"error": f"{setup.scheme} cannot batch events"}
            continue
        try:
            copy = replay(setup, log)
            outcomes, mode = _apply(copy, replace(change, grouped=grouped))
        except (ValueError, NotImplementedError, ApiError) as error:
            result[name] = {"error": describe(error)}
            continue
        costs: list[Any] = [o.cost for o in outcomes]
        result[name] = {"mode": mode, "cost": total(costs)}
    return result
