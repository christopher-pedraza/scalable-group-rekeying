# @Zeyad
"""Experiment 3: what does batching save, and how long do leavers keep access?

For each group size and interval T, the same seeded random events run on every scheme
that supports batches (Star and LKH; TGDH rekeys one event at a time). The events of
each interval [kT, (k+1)T) form one batch, applied at its end (batch_by_interval in
workload.py). A member's events in one window are combined into their net effect, so
a join and leave of the same member in a window cancel. T = 0 is the baseline: one
rekey per event, applied when it happens.

What it measures, per event so different intervals compare:
- cost: wraps, unwraps, bytes on the wire and messages, and how many rekeys ran
- how many events cancelled out (a member back where it started by the window's end)
- the vulnerability window of each leave, in seconds: t_apply minus the time it was
  asked for (a member's first leave of the window). The leaver can read everything
  sent in that window. Cancelled leaves don't count: that member never lost access
- the delay of each join or rejoin, measured the same way: how long a new member waits
  for the group key

Time is in seconds, for a busy group with one membership change per second on
average (RATE), such as a large streaming service. Batches are cut by the clock, not
by a count of events: a batch is applied at the end of its interval even if nothing
else happens, and an interval with no events gives no rekey. The window of a leave
therefore depends on T alone, while how much a batch saves depends on how many events
land in it, about T * RATE. A group that changes twice as often gets the cost shown
here at twice the T; its windows don't change. Computing a rekey takes milliseconds,
far below these intervals, so it is left out of the window.

Expected: cost per event falls as T grows, because one rekey covers many events (a
Star rekey with any leave costs n wraps however many leaves it holds, and LKH shares
the ancestors of several leavers). The average window grows like T / 2 and the longest
stays below T, except for a leave held back because it would empty the group."""

from collections.abc import Sequence
from statistics import mean

from experiments import common
from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.types import (
    Batch,
    Event,
    EventKind,
    MemberId,
    SchemeConfig,
)
from scalable_group_rekeying.workload import batch_by_interval, random_events

SIZES = (256, 1024)
# T in seconds, from half a second to 50 s; 0 = one rekey per event
INTERVALS = (0.0, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 50.0)
N_EVENTS = 300  # about 5 minutes of activity at RATE
RATE = 1.0  # membership changes per second


def _batches(
    members: Sequence[MemberId], events: Sequence[Event], interval: float
) -> list[Batch]:
    """The events as batches: one per event if interval is 0, else one per interval."""
    if interval == 0:
        return [Batch.single(event) for event in events]
    return batch_by_interval(members, events, interval)


def _run(
    scheme: str,
    members: Sequence[MemberId],
    events: Sequence[Event],
    interval: float,
) -> dict[str, float]:
    """Applies the events in batches of the given interval and returns the cost per
    event and the windows of the leaves and joins."""
    batches = _batches(members, events, interval)
    instance = make_scheme(scheme, SchemeConfig(seed=common.SEED))
    instance.init(members)
    costs = [instance.apply(batch).cost for batch in batches]

    # How long each event waited between being asked for and being applied
    leave_waits = [
        b.t_apply - e.time
        for b in batches
        for e in b.events
        if e.kind is EventKind.LEAVE
    ]
    join_waits = [
        b.t_apply - e.time
        for b in batches
        for e in b.events
        if e.kind is not EventKind.LEAVE
    ]

    def per_event(total: int) -> float:
        return round(total / len(events), 2)

    return {
        "rekeys": len(batches),
        "cancelled": len(events) - sum(len(b.events) for b in batches),
        "wraps_per_event": per_event(sum(c.wraps for c in costs)),
        "unwraps_per_event": per_event(sum(c.unwraps for c in costs)),
        "bytes_per_event": per_event(sum(c.bytes_on_wire for c in costs)),
        "messages_per_event": per_event(
            sum(c.messages_multicast + c.messages_unicast for c in costs)
        ),
        "leave_window_avg": round(mean(leave_waits), 2),
        "leave_window_max": round(max(leave_waits), 2),
        "join_delay_avg": round(mean(join_waits), 2),
    }


def _minutes(seconds: float) -> str:
    """A duration for the printout: seconds under a minute, minutes otherwise."""
    if seconds < 10:
        return f"{seconds:.2g} s"
    if seconds < 60:
        return f"{seconds:.0f} s"
    return f"{seconds / 60:.1f} min"


def main() -> None:
    """Runs every batching scheme at every size and interval, prints one line for
    each, and saves the results to results/exp3_batch.json."""
    schemes = [s for s in common.SCHEMES if make_scheme(s).supports_batch]
    rows: list[dict[str, object]] = []
    for n in SIZES:
        # The same events for every scheme and interval
        members = [MemberId(m) for m in range(1, n + 1)]
        events = random_events(members, N_EVENTS, seed=common.SEED, rate=RATE)

        for scheme in schemes:
            for interval in INTERVALS:
                result = _run(scheme, members, events, interval)
                rows.append({"scheme": scheme, "n": n, "interval": interval, **result})
                print(
                    f"{scheme}, n={n}, T={_minutes(interval)}: "
                    f"{result['rekeys']} rekeys, "
                    f"{result['wraps_per_event']} wraps and "
                    f"{result['unwraps_per_event']} unwraps per event, "
                    f"leavers keep access {_minutes(result['leave_window_avg'])} "
                    f"on average (max {_minutes(result['leave_window_max'])})",
                    flush=True,
                )

    print(f"saved to {common.save_results('exp3_batch', rows)}")


if __name__ == "__main__":
    main()
