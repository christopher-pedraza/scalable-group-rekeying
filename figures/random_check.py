"""Runs the verifier on many random workloads: every scheme, correct (no fault),
random initial size and LKH degree, with Star and LKH batched on even seeds. A clean
result finds no bug; it proves nothing.

    uv run python -m figures.random_check

Writes results/random_check.json. Takes several minutes.
"""

import json
import random

from experiments import common

from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.types import Batch, MemberId, SchemeConfig
from scalable_group_rekeying.verifier import Verifier
from scalable_group_rekeying.workload import batch_by_interval, random_events

SEEDS = range(1, 101)
EVENTS = 60


def main() -> None:
    totals = {
        scheme: {"runs": 0, "events": 0, "batches": 0, "violations": 0}
        for scheme in common.SCHEMES
    }
    for seed in SEEDS:
        for scheme, total in totals.items():
            rng = random.Random(seed)
            n, degree = rng.randint(1, 20), rng.randint(2, 5)
            members = [MemberId(i) for i in range(1, n + 1)]
            events = random_events(members, EVENTS, seed=seed, rate=3.0)
            instance = make_scheme(scheme, SchemeConfig(seed=seed, degree=degree))
            if instance.supports_batch and seed % 2 == 0:
                interval = rng.choice([0.5, 1.0, 3.0])
                batches = batch_by_interval(members, events, interval)
            else:
                batches = [Batch.single(event) for event in events]
            # membership and agreement after every batch, secrecy once at the end
            verifier = Verifier(secrecy_every_event=False)
            simulator = Simulator(instance, [verifier])
            simulator.init(members)
            simulator.run(batches)
            verifier.check_history(instance, simulator.transcript, simulator.epochs)
            total["runs"] += 1
            total["events"] += len(events)
            total["batches"] += len(batches)
            total["violations"] += len(verifier.violations)
        if seed % 10 == 0:
            print(f"seed {seed} of {len(SEEDS)}", flush=True)

    for scheme, total in totals.items():
        print(f"{scheme}: {total}")
    common.RESULTS_DIR.mkdir(exist_ok=True)
    path = common.RESULTS_DIR / "random_check.json"
    path.write_text(json.dumps(totals, indent=1) + "\n")
    print(f"saved to {path}")


if __name__ == "__main__":
    main()
