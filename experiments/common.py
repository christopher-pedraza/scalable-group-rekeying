"""Setup and result saving shared by the experiments."""

import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.types import (
    Batch,
    Event,
    EventKind,
    MemberId,
    SchemeConfig,
    to_jsonable,
)
from scalable_group_rekeying.verifier import Verifier

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"
SEED = 1
SCHEMES = (
    "tgdh",
    "star",
)  # TODO: add "lkh" once they are implemented

# A hand-written run on 8 members. It stays fixed instead of coming from workload.py,
# because random events may lack the cases that make a faulty scheme reuse a key, and
# then the experiments won't work:
#   - epochs 1-2 (u9 joins, then leaves) trigger the missing sponsor refresh
#   - epochs 5 and 7 (rejoins) trigger stale key reuse
MEMBERS = tuple(MemberId(m) for m in range(1, 9))
_CHANGES = (
    (EventKind.JOIN, 9),
    (EventKind.LEAVE, 9),
    (EventKind.LEAVE, 2),
    (EventKind.LEAVE, 5),
    (EventKind.REJOIN, 2),
    (EventKind.JOIN, 10),
    (EventKind.REJOIN, 5),
    (EventKind.LEAVE, 1),
)
SCENARIO = tuple(
    Event(len(MEMBERS) + i, kind, MemberId(member))
    for i, (kind, member) in enumerate(_CHANGES)
)


def simulate(
    config: SchemeConfig,
    *,
    scheme: str = "tgdh",
    members: Sequence[MemberId] = MEMBERS,
    events: Sequence[Event] = SCENARIO,
    secrecy_every_event: bool = True,
) -> tuple[Simulator, Verifier]:
    """Runs the events one per batch, with a verifier checking the whole run.

    secrecy_every_event=False checks the history only once, at the end, which is much
    faster on large runs."""
    verifier = Verifier(secrecy_every_event=secrecy_every_event)
    simulator = Simulator(make_scheme(scheme, config), [verifier])
    simulator.init(members)
    simulator.run(Batch.single(event) for event in events)
    if not secrecy_every_event:
        verifier.check_history(simulator.scheme, simulator.transcript, simulator.epochs)
    return simulator, verifier


def save_results(name: str, rows: Sequence[Mapping[str, object]]) -> Path:
    """Writes the rows to results/<name>.json, replacing it, and returns the path.

    Each value must be something to_jsonable() accepts, so not a dict."""
    plain = [{key: to_jsonable(value) for key, value in row.items()} for row in rows]
    RESULTS_DIR.mkdir(exist_ok=True)
    path = RESULTS_DIR / f"{name}.json"
    path.write_text(json.dumps(plain, indent=2) + "\n")
    return path
