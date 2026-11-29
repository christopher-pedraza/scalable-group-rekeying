# @Zeyad
"""Experiment 2: how does the degree of LKH's tree change its cost?

For a fixed group size n and each degree d, the same seeded random events run on LKH,
one event per batch, as in experiment 1. The cost rows of the joins (rejoins included)
and of the leaves are averaged separately.

The trade-off: a small degree makes a deep tree, so a leave changes many levels but
each needs few wraps; a large degree makes a shallow tree, but each level needs one
wrap per child. In a balanced tree with L = log_d(n) levels:
- a leave costs about d * L - 1 wraps (d per level, minus the leaver's own slot)
- a join costs about L + 1 wraps (each new key under its old one, plus the joiner's
  unicast)
- each member holds about L + 1 keys, so a larger degree means less to store
d * log_d(n) is smallest near d = 3, so d = 3 or 4 should be cheapest for leaves, as
in Wong et al. Each row has those predictions next to what was measured.

The tree's height (its deepest leaf) is recorded too, but it overstates the cost:
after a few splits the deepest leaf is a level below most members."""

import math

from experiments import common
from experiments.exp1_scaling import _average, _costs
from scalable_group_rekeying.types import MemberId, SchemeConfig
from scalable_group_rekeying.workload import random_events

# Several sizes, to show the best degree is the same at each. Powers of 4 give perfect
# trees at d = 2 and 4, so 100 and 600 check uneven trees too
SIZES = (16, 64, 100, 256, 600, 1024)
DEGREES = (2, 3, 4, 5, 6, 7, 8)
EVENTS_PER_RUN = 60  # about 30 joins and 30 leaves


def main() -> None:
    """Runs LKH at every size and degree, prints one line for each, and saves the
    averages to results/exp2_degree.json."""
    rows: list[dict[str, object]] = []
    for n in SIZES:
        # The same events for every degree, so differences come from the degree
        members = [MemberId(m) for m in range(1, n + 1)]
        events = random_events(members, EVENTS_PER_RUN, seed=common.SEED)

        for d in DEGREES:
            config = SchemeConfig(seed=common.SEED, degree=d)
            costs = _costs("lkh", members, events, config)

            line = []
            for kind, group in (
                ("join", [c for c in costs if c.n_joins]),
                ("leave", [c for c in costs if c.n_leaves]),
            ):
                if not group:
                    continue
                averages = _average(group)
                levels = math.log(n, d)  # of a balanced tree over n members
                predicted = d * levels - 1 if kind == "leave" else levels + 1
                row: dict[str, object] = {"n": n, "degree": d, "kind": kind}
                row.update(averages)
                row["predicted_wraps"] = round(predicted, 2)
                row["keys_per_member"] = round(levels + 1, 2)
                rows.append(row)
                line.append(
                    f"{kind} {averages['wraps']} wraps (predicted {predicted:.1f}), "
                    f"{averages['unwraps']} unwraps"
                )
            print(
                f"n={n}, d={d}, height {costs[-1].height}: " + ", ".join(line),
                flush=True,
            )

    print(f"saved to {common.save_results('exp2_degree', rows)}")


if __name__ == "__main__":
    main()
