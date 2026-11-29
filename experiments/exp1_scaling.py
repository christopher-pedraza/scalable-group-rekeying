# @Zeyad
"""Experiment 1: how does the cost of one join and one leave grow with the group size?

For each size n, the same seeded random events run on every scheme, one event per
batch. The cost rows of the joins (rejoins included) and of the leaves are averaged
separately. Setting up the group (init) isn't measured. No verifier runs here:
experiments 4 to 7 check security, and the verifier is the slowest part.

Expected: Star joins cost 2 wraps and leaves n - 1; LKH grows like d log_d n wraps.
TGDH has two numbers that grow differently: the exponentiations of the busiest member
(modexp_serial, which sets how long a rekey takes) grow like log n, but the total over
all members grows like n, because every member recomputes its own path. Wraps and
exponentiations are different units (an AES encryption is far cheaper than a modexp),
so compare schemes on bytes on the wire, or on measured time, not wraps against modexps.

Sizes stop at 1024 because the simulation plays every member in one process, and TGDH
keeps one tree per member, so its memory grows like n^2. The costs are protocol counts,
so they don't depend on that limit."""

from collections.abc import Sequence
from statistics import mean

from experiments import common
from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.types import (
    Batch,
    Event,
    EventCost,
    MemberId,
    SchemeConfig,
)
from scalable_group_rekeying.workload import random_events

SIZES = (16, 32, 64, 128, 256, 512, 1024)
EVENTS_PER_SIZE = 60  # about 30 joins and 30 leaves per size


def _costs(
    scheme: str,
    members: Sequence[MemberId],
    events: Sequence[Event],
    config: SchemeConfig | None = None,
) -> list[EventCost]:
    """Sets up the group, then applies the events one per batch. Returns the cost row
    of each event, in order. Without a config, uses the shared seed and defaults."""
    instance = make_scheme(scheme, config or SchemeConfig(seed=common.SEED))
    instance.init(members)
    return [instance.apply(Batch.single(event)).cost for event in events]


def _average(costs: Sequence[EventCost]) -> dict[str, float]:
    """The mean of each measurement over the given events, rounded to 2 decimals."""

    def avg(values: Sequence[int]) -> float:
        return round(mean(values), 2)

    return {
        "events": len(costs),
        "members": avg([c.members_before for c in costs]),
        "wraps": avg([c.wraps for c in costs]),
        "key_encryptions": avg([c.key_encryptions for c in costs]),
        "unwraps": avg([c.unwraps for c in costs]),
        "messages": avg([c.messages_multicast + c.messages_unicast for c in costs]),
        "bytes": avg([c.bytes_on_wire for c in costs]),
        "modexp_total": avg([c.modexp_total for c in costs]),
        "modexp_serial": avg([c.modexp_serial for c in costs]),
        "height": avg([c.height for c in costs]),
    }


def _describe(row: dict[str, object]) -> str:
    """The main measurements of a row in a few words: wraps by the controller and
    unwraps by the members for schemes that encrypt keys, exponentiations for TGDH."""
    if row["wraps"]:
        return f"{row['wraps']} wraps, {row['unwraps']} unwraps"
    return f"{row['modexp_total']} modexp (serial {row['modexp_serial']})"


def main() -> None:
    """Runs every scheme at every size, prints one line for each, and saves the
    averages to results/exp1_scaling.json."""
    rows: list[dict[str, object]] = []
    for n in SIZES:
        # The same events for every scheme, so differences come from the scheme
        members = [MemberId(m) for m in range(1, n + 1)]
        events = random_events(members, EVENTS_PER_SIZE, seed=common.SEED)

        for scheme in common.SCHEMES:
            costs = _costs(scheme, members, events)

            # One event per batch, so each row is either one leave or one join/rejoin
            by_kind = {
                "join": [c for c in costs if c.n_joins],
                "leave": [c for c in costs if c.n_leaves],
            }
            line = []
            for kind, group in by_kind.items():
                if not group:
                    continue
                row: dict[str, object] = {"scheme": scheme, "n": n, "kind": kind}
                row.update(_average(group))
                rows.append(row)
                line.append(f"{kind} {_describe(row)}")
            print(f"{scheme}, n={n}: " + ", ".join(line), flush=True)

    print(f"saved to {common.save_results('exp1_scaling', rows)}")


if __name__ == "__main__":
    main()
