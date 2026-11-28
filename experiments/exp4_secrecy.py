# @Chris
"""Experiment 4: does the verifier accept a correct run and catch each injected fault?

Each scheme runs the shared scenario, which includes rejoins, once without a fault and
once for every fault it supports. All checks run after every event."""

from collections import Counter

from experiments import common
from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.types import Fault, SchemeConfig
from scalable_group_rekeying.verifier import Check, Violation

# For each fault, the checks that should report violations. All others should be clean
# TODO: add WRAP_UNDER_DEPARTED and SKIP_ANCESTOR once LKH implements them
EXPECTED: dict[Fault, set[Check]] = {
    Fault.NONE: set(),
    Fault.STALE_KEY_REUSE: {Check.KEY_REUSE},
    Fault.NO_SPONSOR_REFRESH: {Check.KEY_REUSE},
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
            as_expected = set(counts) == EXPECTED[fault]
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
