# @Chris
"""Experiment 5: can former members who pool their keys read an epoch none of them was
in?

Several members leave at different times. Every group of two or more of them then
attacks all the epochs that none of the group was in. As a control, the same pooled keys
must open every epoch that one of the group was in."""

from collections.abc import Sequence
from itertools import combinations

from experiments import common
from scalable_group_rekeying.games import collusion
from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.types import (
    Event,
    EventKind,
    KeyRing,
    MemberId,
    SchemeConfig,
)
from scalable_group_rekeying.verifier import can_read, closure

# Members 2, 5, 7, 9 and 10 each end up outside the group. Their stays differ, which
# leaves gaps between them to attack, and member 2 comes back once
_CHANGES = (
    (EventKind.LEAVE, 2),
    (EventKind.LEAVE, 7),
    (EventKind.JOIN, 9),
    (EventKind.REJOIN, 2),
    (EventKind.LEAVE, 9),
    (EventKind.LEAVE, 2),
    (EventKind.LEAVE, 5),
    (EventKind.JOIN, 10),
    (EventKind.LEAVE, 10),
    (EventKind.JOIN, 11),
)
SCENARIO = tuple(
    Event(len(common.MEMBERS) + i, kind, MemberId(member))
    for i, (kind, member) in enumerate(_CHANGES)
)


def _own_epochs(simulator: Simulator, rings: Sequence[KeyRing]) -> tuple[int, int]:
    """The control. Returns how many epochs had one of these people as a member, and how
    many of those their pooled keys open."""
    people = {ring.member for ring in rings}
    own = [r.epoch for r in simulator.epochs if not people.isdisjoint(r.members)]
    pooled = (held.key for ring in rings for held in ring.history)
    keys = closure(pooled, simulator.transcript, simulator.scheme.config.dh)
    probes = {data.epoch: data for data in simulator.transcript.data}
    return len(own), sum(can_read(keys, probes[epoch]) for epoch in own)


def main() -> None:
    """Plays every coalition of former members against each scheme, prints one summary
    line per scheme and saves every game to results/exp5_collusion.json."""
    rows: list[dict[str, object]] = []
    for scheme in common.SCHEMES:
        simulator, _ = common.simulate(
            SchemeConfig(seed=common.SEED),
            scheme=scheme,
            events=SCENARIO,
            secrecy_every_event=False,
        )
        former = sorted({e.member for e in SCENARIO if e.kind is EventKind.LEAVE})
        coalitions = [
            coalition
            for size in range(2, len(former) + 1)
            for coalition in combinations(former, size)
        ]

        won = passed = 0
        for coalition in coalitions:
            rings = [simulator.scheme.keyring(m) for m in coalition]
            game = collusion(
                rings,
                simulator.transcript,
                simulator.epochs,
                simulator.scheme.config.dh,
            )
            own, opened = _own_epochs(simulator, rings)
            won += game.adversary_won
            passed += opened == own
            rows.append(
                {
                    "scheme": scheme,
                    "coalition": coalition,
                    "result": game,
                    "own_epochs": own,
                    "own_epochs_opened": opened,
                }
            )

        total = len(coalitions)
        verdict = "as expected" if won == 0 and passed == total else "UNEXPECTED"
        print(
            f"{scheme}: {won} of {total} coalitions read an epoch none of them was in, "
            f"{passed} of {total} opened all their own ({verdict})"
        )

    print(f"saved to {common.save_results('exp5_collusion', rows)}")


if __name__ == "__main__":
    main()
