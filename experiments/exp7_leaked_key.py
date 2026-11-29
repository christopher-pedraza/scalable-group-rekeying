# @Chris
"""Experiment 7: if one group key leaks, can an outsider read any other epoch?

Each scheme runs the shared scenario, once without a fault and once for every fault it
supports. The key of each epoch is then leaked on its own, along with the whole
transcript. In TGDH, an old key comes back without sponsor refresh, which shows that the
game can be won. Star can lose it even without a fault, because a join sends the new
group key encrypted under the old one."""

from experiments import common
from scalable_group_rekeying.games import GameResult, leaked_key
from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.types import Fault, SchemeConfig

# For each scheme and fault, whether some leaked key should expose another epoch
# TODO: add the "lkh" entries once it is implemented
EXPECTED: dict[tuple[str, Fault], bool] = {
    ("tgdh", Fault.NONE): False,
    ("tgdh", Fault.STALE_KEY_REUSE): False,
    ("tgdh", Fault.NO_SPONSOR_REFRESH): True,
    ("star", Fault.NONE): True,
    ("star", Fault.STALE_KEY_REUSE): True,
    ("star", Fault.WRAP_UNDER_DEPARTED): True,
    # LKH: predictions. They assume a join sends new keys encrypted under old ones TODO
    # ("lkh", Fault.NONE): True,
    # ("lkh", Fault.STALE_KEY_REUSE): True,
    # ("lkh", Fault.WRAP_UNDER_DEPARTED): True,
    # ("lkh", Fault.SKIP_ANCESTOR): True,
}


def _play(scheme: str, fault: Fault) -> list[GameResult]:
    """Runs the scenario, then leaks each epoch's key in turn. Returns one result per
    epoch, in order."""
    config = SchemeConfig(seed=common.SEED, fault=fault)
    simulator, _ = common.simulate(config, scheme=scheme, secrecy_every_event=False)
    return [
        leaked_key(simulator.transcript, simulator.epochs, record.epoch, config.dh)
        for record in simulator.epochs
    ]


def main() -> None:
    """Plays every scheme and fault, prints one summary line for each and saves every
    game to results/exp7_leaked_key.json."""
    rows: list[dict[str, object]] = []
    for scheme in common.SCHEMES:
        supported = make_scheme(scheme).supported_faults
        for fault in (f for f in Fault if f in supported):
            games = _play(scheme, fault)
            for epoch, game in enumerate(games):
                rows.append(
                    {
                        "scheme": scheme,
                        "fault": fault,
                        "leaked_epoch": epoch,
                        "result": game,
                    }
                )

            exposed = [
                f"the key of epoch {epoch} reads {list(game.epochs_broken)}"
                for epoch, game in enumerate(games)
                if game.adversary_won
            ]
            found = f"{len(exposed)} of {len(games)} leaked keys read another epoch"
            if exposed:
                found += ": " + ", ".join(exposed)
            as_expected = bool(exposed) == EXPECTED[scheme, fault]
            verdict = "as expected" if as_expected else "UNEXPECTED"
            print(f"{scheme}, {fault}: {found} ({verdict})")

    print(f"saved to {common.save_results('exp7_leaked_key', rows)}")


if __name__ == "__main__":
    main()
