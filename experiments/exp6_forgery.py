# @Chris
"""Experiment 6: can a current member make another accept a forged rekey message?

Every attacker and victim pair is tried, with signing on and then off. The unsigned
runs are the control: without the signature check, the forgeries should get through."""

from itertools import permutations, product

from experiments import common
from scalable_group_rekeying.games import GameResult, forged_rekey
from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.types import MemberId, SchemeConfig


def _play(
    scheme: str, sign: bool, attacker: MemberId, victim: MemberId
) -> tuple[GameResult | None, str | None]:
    """Plays the game on a fresh group. Returns the result, or the reason it couldn't
    be played."""
    group = make_scheme(scheme, SchemeConfig(seed=common.SEED, sign=sign))
    group.init(common.MEMBERS)
    try:
        return forged_rekey(group, attacker, victim), None
    except ValueError as error:
        return None, str(error)


def main() -> None:
    """Plays all the games, prints one summary line per scheme and signing setting, and
    saves every game to results/exp6_forgery.json."""
    rows: list[dict[str, object]] = []
    for scheme, sign in product(common.SCHEMES, (True, False)):
        games: list[GameResult] = []
        skips = 0
        for attacker, victim in permutations(common.MEMBERS, 2):
            game, reason = _play(scheme, sign, attacker, victim)
            rows.append(
                {
                    "scheme": scheme,
                    "signed": sign,
                    "attacker": attacker,
                    "victim": victim,
                    "result": game,
                    "skipped": reason,
                }
            )
            if game is None:
                skips += 1
            else:
                games.append(game)

        won = sum(game.adversary_won for game in games)
        expected = 0 if sign else len(games)
        verdict = "as expected" if games and won == expected else "UNEXPECTED"
        print(
            f"{scheme}, {'signed' if sign else 'unsigned'}: attacker won {won} of "
            f"{len(games)} games, {skips} pairs skipped ({verdict})"
        )

    print(f"saved to {common.save_results('exp6_forgery', rows)}")


if __name__ == "__main__":
    main()
