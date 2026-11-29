"""Tests for the Star scheme: correct runs, injected faults, rejected messages and
snapshots."""

import random
from dataclasses import replace

import pytest

from scalable_group_rekeying.crypto import wrap, wrap_context
from scalable_group_rekeying.scheme import RekeyOutcome, make_scheme
from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.star import Star
from scalable_group_rekeying.types import (
    Batch,
    Epoch,
    Event,
    EventKind,
    Fault,
    KeyRef,
    MemberId,
    RekeyMessage,
    SchemeConfig,
    Wrap,
)
from scalable_group_rekeying.verifier import Check, Verifier

JOIN, LEAVE, REJOIN = EventKind.JOIN, EventKind.LEAVE, EventKind.REJOIN


def ids(*numbers: int) -> list[MemberId]:
    """Member ids from plain numbers."""
    return [MemberId(n) for n in numbers]


def make_star(size: int = 4, **config: object) -> Star:
    """A Star with an initial group of members 1 to size."""
    star = Star(SchemeConfig(seed=1, **config))  # type: ignore[arg-type]
    star.init(ids(*range(1, size + 1)))
    return star


def make_group(
    size: int, config: SchemeConfig | None = None
) -> tuple[Simulator, Verifier]:
    """A verified simulator holding an initial Star group of members 1 to size."""
    verifier = Verifier()
    simulator = Simulator(Star(config or SchemeConfig(seed=1)), [verifier])
    simulator.init(ids(*range(1, size + 1)))
    return simulator, verifier


def batch(*changes: tuple[EventKind, int]) -> Batch:
    """One batch holding the given (kind, member) events."""
    events = tuple(
        Event(1000 + i, kind, MemberId(m)) for i, (kind, m) in enumerate(changes)
    )
    return Batch(events, 0.0)


def change(simulator: Simulator, kind: EventKind, member: int) -> RekeyOutcome:
    """Applies one membership event."""
    event = Event(1000 + len(simulator.epochs), kind, MemberId(member))
    return simulator.apply(Batch.single(event))


def random_changes(simulator: Simulator, count: int, seed: int) -> None:
    """Applies count random but valid events to a group that was just initialised."""
    rng = random.Random(seed)
    joined = set(simulator.epochs[-1].members)  # everyone who was ever a member
    for _ in range(count):
        current = simulator.epochs[-1].members
        former = joined - current
        kinds = [JOIN]
        if len(current) > 1:
            kinds.append(LEAVE)
        if former:
            kinds.append(REJOIN)
        kind = rng.choice(kinds)
        if kind is JOIN:
            member = MemberId(max(joined) + 1)
        else:
            member = rng.choice(sorted(current if kind is LEAVE else former))
        joined.add(member)
        change(simulator, kind, member)


def assert_everyone_in_sync(star: Star) -> None:
    """Every current member holds the real group key."""
    for m in star.members():
        assert star.member_group_key(m) == star.group_key(), f"member {m}"


def replay(star: Star, member: MemberId, outcomes: list[RekeyOutcome]) -> None:
    """An eavesdropping ex-member tries every message it saw."""
    for outcome in outcomes:
        for msg in outcome.messages:
            star.deliver(member, msg)


def forge_wrap(star: Star, epoch: Epoch, payload: tuple[KeyRef, bytes]) -> Wrap:
    """What a current member can build: a new 'group key' under the current one."""
    ref, tek = star.group_key()
    context = wrap_context(ref, (payload[0],), epoch)
    return Wrap(ref, (payload[0],), wrap(tek, payload[1], context, b"\x00" * 12))


# ---------- correct runs ----------


def test_factory_builds_star() -> None:
    """make_scheme finds Star by name."""
    assert isinstance(make_scheme("star"), Star)


def test_init_gives_everyone_the_group_key() -> None:
    """One multicast carries the TEK wrapped under each of the members' KEKs."""
    star = Star(SchemeConfig(seed=1))
    outcome = star.init(ids(1, 2, 3, 4))

    assert star.members() == {1, 2, 3, 4}
    assert star.height() == 1
    assert_everyone_in_sync(star)
    assert (outcome.cost.messages_multicast, outcome.cost.messages_unicast) == (1, 0)
    assert (outcome.cost.wraps, outcome.cost.unwraps) == (4, 4)


def test_join_costs_two_wraps() -> None:
    """The new TEK goes under the old one for the group and under the joiner's KEK."""
    star = make_star(4)
    old_ref, _ = star.group_key()

    outcome = star.join(MemberId(5))

    assert star.group_key()[0] == KeyRef(old_ref.node, old_ref.version + 1)
    assert_everyone_in_sync(star)
    assert (outcome.cost.messages_multicast, outcome.cost.messages_unicast) == (1, 1)
    assert outcome.cost.wraps == 2
    assert outcome.cost.unwraps == 5


def test_leave_costs_one_wrap_per_remaining_member() -> None:
    """The leaver holds the old TEK, so the new one goes under every stayer's KEK."""
    star = make_star(6)

    outcome = star.leave(MemberId(3))

    assert star.members() == {1, 2, 4, 5, 6}
    assert_everyone_in_sync(star)
    assert outcome.cost.wraps == 5
    assert outcome.cost.messages_multicast == 1


def test_mixed_batch() -> None:
    """Two leaves, a join and a rejoin give one rekey: 2 stayers under their KEKs in
    a multicast, plus a unicast for each of the 2 joiners."""
    star = make_star(5)
    star.leave(MemberId(5))

    outcome = star.apply(batch((LEAVE, 1), (LEAVE, 2), (JOIN, 6), (REJOIN, 5)))

    assert star.members() == {3, 4, 5, 6}
    assert_everyone_in_sync(star)
    assert outcome.cost.wraps == 4
    assert (outcome.cost.messages_multicast, outcome.cost.messages_unicast) == (1, 2)


def test_same_seed_same_run() -> None:
    """A seeded run is reproducible down to every message."""

    def run() -> list[RekeyOutcome]:
        star = Star(SchemeConfig(seed=9))
        return [star.init(ids(1, 2, 3)), star.join(MemberId(4)), star.leave(1)]  # type: ignore[arg-type]

    assert run() == run()


@pytest.mark.parametrize(
    "config",
    [
        SchemeConfig(seed=1),
        SchemeConfig(seed=2),
        SchemeConfig(seed=3, sign=False, cache=False),
    ],
    ids=["seed1", "seed2", "unsigned-uncached"],
)
def test_random_changes_leave_no_findings(config: SchemeConfig) -> None:
    """A long mix of joins, leaves and rejoins passes every check after every event."""
    simulator, verifier = make_group(5, config)

    random_changes(simulator, 25, seed=config.seed or 0)

    assert verifier.violations == set()


def test_leaver_cannot_get_later_keys() -> None:
    """A leaver who replays every later message stays on the key it left with."""
    star = make_star(4)
    leaver = MemberId(2)
    before = star.member_group_key(leaver)
    outcomes = [star.leave(leaver), star.join(MemberId(5)), star.leave(MemberId(3))]

    replay(star, leaver, outcomes)

    assert star.member_group_key(leaver) == before
    held = star.keyring(leaver).ever_held().values()
    assert star.group_key()[1] not in held


def test_joiner_cannot_read_older_keys() -> None:
    """A joiner who replays earlier messages learns no key from before it joined."""
    star = make_star(3)
    old_outcomes = [star.join(MemberId(4)), star.leave(MemberId(1))]
    old_keys = [star.group_key()[1]]
    joiner = MemberId(9)

    star.join(joiner)
    replay(star, joiner, old_outcomes)

    assert not set(old_keys) & set(star.keyring(joiner).ever_held().values())


def test_rejoiner_gets_new_leaf_and_misses_its_absence() -> None:
    """A rejoiner gets a new node and KEK and can't read the epochs it was away."""
    star = make_star(3)
    m = MemberId(3)
    old_leaf = star._leaves[m][0]
    star.leave(m)
    absent = star.join(MemberId(4))
    missed_key = star.group_key()

    star.rejoin(m)
    replay(star, m, [absent])

    assert star._leaves[m][0].node != old_leaf.node
    assert missed_key[1] not in star.keyring(m).ever_held().values()
    assert star.member_group_key(m) == star.group_key()


# ---------- injected faults ----------


def test_stale_key_reuse_lets_a_leaver_keep_reading() -> None:
    """The version changes but the bytes don't, so the leaver still holds the key."""
    star = make_star(3, fault=Fault.STALE_KEY_REUSE)
    _, before = star.group_key()

    star.leave(MemberId(1))

    assert star.group_key()[1] == before
    assert before in star.keyring(MemberId(1)).ever_held().values()


def test_wrap_under_departed_lets_a_leaver_unwrap() -> None:
    """Wrapping under the old TEK after a leave hands the leaver the new one."""
    star = make_star(3, fault=Fault.WRAP_UNDER_DEPARTED)
    outcome = star.leave(MemberId(1))

    replay(star, MemberId(1), [outcome])

    assert star.member_group_key(MemberId(1)) == star.group_key()


@pytest.mark.parametrize(
    ("fault", "expected"),
    [
        (Fault.NONE, set()),
        (Fault.STALE_KEY_REUSE, {Check.KEY_REUSE, Check.SECRECY}),
        (Fault.WRAP_UNDER_DEPARTED, {Check.SECRECY}),
    ],
)
def test_the_verifier_reports_each_fault(fault: Fault, expected: set[Check]) -> None:
    """A leave and a join are enough for the verifier to catch each fault."""
    simulator, verifier = make_group(4, SchemeConfig(seed=1, fault=fault))

    change(simulator, LEAVE, 2)
    change(simulator, JOIN, 5)

    assert {v.check for v in verifier.violations} == expected


@pytest.mark.parametrize("fault", [Fault.SKIP_ANCESTOR, Fault.NO_SPONSOR_REFRESH])
def test_faults_of_other_schemes_are_refused(fault: Fault) -> None:
    """Asking for a fault Star can't inject fails at once instead of running clean."""
    with pytest.raises(ValueError, match="does not support fault"):
        Star(SchemeConfig(fault=fault))


# ---------- rejected messages ----------


def test_replay_and_misaddressed_messages_are_rejected() -> None:
    """Old, someone else's, or for a member who never joined: nothing changes."""
    star = make_star(3)
    outcome = star.join(MemberId(4))
    multicast, unicast = outcome.messages

    assert not star.deliver(MemberId(1), multicast).accepted  # already done
    assert not star.deliver(MemberId(1), unicast).accepted  # meant for 4
    assert not star.deliver(MemberId(77), multicast).accepted  # never joined


def test_member_cannot_act_as_controller() -> None:
    """A member's own signature isn't the controller's, under either sender."""
    star = make_star(3)
    epoch = Epoch(star.epoch + 1)
    root = star.group_key()[0].node
    fake = forge_wrap(star, epoch, (KeyRef(root, 999), b"\x00" * 32))
    msg = RekeyMessage(epoch, sender=MemberId(1), wraps=(fake,))

    assert not star.deliver(MemberId(2), star._signed(msg)).accepted
    forged = replace(msg, sender=None, signature=star._signed(msg).signature)
    assert not star.deliver(MemberId(2), forged).accepted


def test_without_signatures_a_forged_key_is_accepted() -> None:
    """Shows why signing matters (experiment 6)."""
    star = make_star(3, sign=False)
    ref, _ = star.group_key()
    fake_ref, fake_key = KeyRef(ref.node, ref.version + 1), b"\x01" * 32
    epoch = Epoch(star.epoch + 1)
    msg = RekeyMessage(
        epoch, sender=None, wraps=(forge_wrap(star, epoch, (fake_ref, fake_key)),)
    )

    assert star.deliver(MemberId(2), msg).accepted
    assert star.member_group_key(MemberId(2)) == (fake_ref, fake_key)


# ---------- snapshots ----------


def test_snapshot_shows_the_last_join() -> None:
    """After a join, the joiner's view holds the root and its own leaf, both new, and
    the arrows show the TEK under the old TEK and under the joiner's KEK."""
    star = make_star(3)
    star.join(MemberId(4))
    ref, tek = star.group_key()

    snap = star.snapshot(viewer=MemberId(4))

    assert snap.scheme == "star" and snap.epoch == 1
    assert snap.members == (1, 2, 3, 4)
    root = next(n for n in snap.nodes if n.id == snap.root)
    assert root.size == 4 and root.version == ref.version
    assert root.changed and root.held
    assert tek.hex() not in repr(snap)  # only fingerprints
    joiner_leaf = next(n for n in snap.nodes if n.member == 4)
    assert joiner_leaf.changed and joiner_leaf.held
    other_leaf = next(n for n in snap.nodes if n.member == 1)
    assert not other_leaf.changed and not other_leaf.held
    assert {(e.wrapper, e.payload) for e in snap.wrap_edges} == {
        (snap.root, snap.root),
        (joiner_leaf.id, snap.root),
    }
    assert snap.last_event == "join u4"
