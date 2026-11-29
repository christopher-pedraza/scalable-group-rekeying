# @Chris
"""Experiment 4: does the verifier accept a correct run and catch each injected fault?

Each scheme runs the shared scenario, which includes rejoins, once without a fault and
once for every fault it supports. All checks run after every event.

A run is as expected if exactly the expected checks report violations and they include
the evidence for that scheme and fault:
- TGDH, missing sponsor refresh: epoch 2 repeats the group key of epoch 0
- TGDH, stale key reuse: violations at the rejoin epochs and no others
- Star, stale key reuse: every later epoch repeats the group key of epoch 0
- Star, wrap under departed: violations at every epoch from the first leave on
- LKH, stale key reuse: the root's bytes never change, so every later epoch repeats
  the group key of epoch 0, as in Star
- LKH, wrap under departed and skipped ancestor: the first leaver (u9) can still read
  the epoch it left, and the violations start there"""

from collections import Counter
from collections.abc import Callable

from experiments import common
from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.types import Epoch, EventKind, Fault, SchemeConfig
from scalable_group_rekeying.verifier import Check, Violation

# For each scheme and fault, the checks that should report violations. All others should
# be clean
EXPECTED: dict[tuple[str, Fault], set[Check]] = {
    ("tgdh", Fault.NONE): set(),
    ("tgdh", Fault.STALE_KEY_REUSE): {Check.KEY_REUSE},
    ("tgdh", Fault.NO_SPONSOR_REFRESH): {Check.KEY_REUSE},
    ("star", Fault.NONE): set(),
    ("star", Fault.STALE_KEY_REUSE): {Check.KEY_REUSE, Check.SECRECY},
    ("star", Fault.WRAP_UNDER_DEPARTED): {Check.SECRECY},
    ("lkh", Fault.NONE): set(),
    ("lkh", Fault.STALE_KEY_REUSE): {Check.KEY_REUSE, Check.SECRECY},
    ("lkh", Fault.WRAP_UNDER_DEPARTED): {Check.SECRECY},
    ("lkh", Fault.SKIP_ANCESTOR): {Check.SECRECY},
}


def _epochs_of(kind: EventKind) -> set[Epoch]:
    """The epochs created by the scenario's events of one kind. The scenario runs one
    event per batch, so its first event creates epoch 1."""
    return {
        Epoch(epoch)
        for epoch, event in enumerate(common.SCENARIO, start=1)
        if event.kind is kind
    }


def _same_as_first(epoch: int) -> Violation:
    """The finding that an epoch has the same group key as epoch 0."""
    detail = "same group key as epoch 0"
    return Violation(Check.KEY_REUSE, Epoch(epoch), None, detail)


LAST_EPOCH = len(common.SCENARIO)
REJOIN_EPOCHS = _epochs_of(EventKind.REJOIN)
# A Star leaver holds the old group key, so it can follow every key from then on
SINCE_FIRST_LEAVE = set(range(min(_epochs_of(EventKind.LEAVE)), LAST_EPOCH + 1))
# u9 joins and then leaves. Without a refresh, TGDH is back to its first key
# hardcoded based on the fixed scenario. Gives what the verifier would create when it
# finds that epoch 2 has the same group key as epoch 0
SPONSOR_REUSE = _same_as_first(2)
# A stale Star never changes the bytes of its first group key, and neither does LKH
STALE_STAR_REUSE = {_same_as_first(epoch) for epoch in range(1, LAST_EPOCH + 1)}
# In LKH with a skipped ancestor or a wrap under the departed, the first leaver (u9, at
# epoch 2) still gets the new group key of the very epoch it left
FIRST_LEAVER_READS = Violation(
    Check.SECRECY,
    Epoch(min(_epochs_of(EventKind.LEAVE))),
    common.SCENARIO[min(_epochs_of(EventKind.LEAVE)) - 1].member,
    "can read as a non-member",
)

# For each scheme and fault, what its violations must also show, so that the right check
# failing for the wrong reason doesn't pass
EVIDENCE: dict[tuple[str, Fault], Callable[[list[Violation]], bool]] = {
    ("tgdh", Fault.NONE): lambda found: True,
    ("tgdh", Fault.STALE_KEY_REUSE): lambda found: (
        {v.epoch for v in found} == REJOIN_EPOCHS
    ),
    ("tgdh", Fault.NO_SPONSOR_REFRESH): lambda found: SPONSOR_REUSE in found,
    ("star", Fault.NONE): lambda found: True,
    ("star", Fault.STALE_KEY_REUSE): lambda found: set(found) >= STALE_STAR_REUSE,
    ("star", Fault.WRAP_UNDER_DEPARTED): lambda found: (
        {v.epoch for v in found} == SINCE_FIRST_LEAVE
    ),
    ("lkh", Fault.NONE): lambda found: True,
    ("lkh", Fault.STALE_KEY_REUSE): lambda found: set(found) >= STALE_STAR_REUSE,
    ("lkh", Fault.WRAP_UNDER_DEPARTED): lambda found: (
        FIRST_LEAVER_READS in found
        and min(v.epoch for v in found) == min(_epochs_of(EventKind.LEAVE))
    ),
    ("lkh", Fault.SKIP_ANCESTOR): lambda found: (
        FIRST_LEAVER_READS in found
        and min(v.epoch for v in found) == min(_epochs_of(EventKind.LEAVE))
    ),
}


def _violations(scheme: str, fault: Fault) -> list[Violation]:
    """Runs the scenario with one fault and returns what the verifier found, ordered by
    epoch."""
    config = SchemeConfig(seed=common.SEED, fault=fault)
    _, verifier = common.simulate(config, scheme=scheme)
    return sorted(
        verifier.violations,
        key=lambda v: (v.epoch, v.check, v.member or 0, v.detail),
    )


def main() -> None:
    """Runs every scheme and fault, prints one summary line for each, and saves the
    counts and violations to results/exp4_secrecy.json."""
    rows: list[dict[str, object]] = []
    for scheme in common.SCHEMES:
        supported = make_scheme(scheme).supported_faults
        for fault in (f for f in Fault if f in supported):
            violations = _violations(scheme, fault)
            counts = Counter(v.check for v in violations)
            key = (scheme, fault)
            as_expected = set(counts) == EXPECTED[key] and EVIDENCE[key](violations)
            rows.append(
                {
                    "scheme": scheme,
                    "fault": fault,
                    **{check.value: counts[check] for check in Check},
                    "as_expected": as_expected,
                    "violations": violations,
                }
            )

            found = "no violations"
            if violations:
                totals = ", ".join(f"{n} {check}" for check, n in counts.items())
                found = f"{totals}, first at epoch {violations[0].epoch}"
            verdict = "as expected" if as_expected else "UNEXPECTED"
            print(f"{scheme}, {fault}: {found} ({verdict})")

    print(f"saved to {common.save_results('exp4_secrecy', rows)}")


if __name__ == "__main__":
    main()
