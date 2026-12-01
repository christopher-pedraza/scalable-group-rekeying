"""Tests for the LKH scheme: correct runs, tree shape, injected faults, rejected
messages and snapshots."""

import random
from dataclasses import replace

import pytest

from scalable_group_rekeying.crypto import wrap, wrap_context
from scalable_group_rekeying.lkh import LKH, _depth, _nodes
from scalable_group_rekeying.scheme import RekeyOutcome, make_scheme
from scalable_group_rekeying.simulator import Simulator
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
from scalable_group_rekeying.workload import batch_by_interval, random_events

JOIN, LEAVE, REJOIN = EventKind.JOIN, EventKind.LEAVE, EventKind.REJOIN


def ids(*numbers: int) -> list[MemberId]:
    """Member ids from plain numbers."""
    return [MemberId(n) for n in numbers]


def make_lkh(size: int = 8, **config: object) -> LKH:
    """An LKH with an initial group of members 1 to size."""
    lkh = LKH(SchemeConfig(seed=1, **config))  # type: ignore[arg-type]
    lkh.init(ids(*range(1, size + 1)))
    return lkh


def make_group(
    size: int, config: SchemeConfig | None = None
) -> tuple[Simulator, Verifier]:
    """A verified simulator holding an initial LKH group of members 1 to size."""
    verifier = Verifier()
    simulator = Simulator(LKH(config or SchemeConfig(seed=1)), [verifier])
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


def assert_everyone_in_sync(lkh: LKH) -> None:
    """Every current member holds the real group key."""
    for m in lkh.members():
        assert lkh.member_group_key(m) == lkh.group_key(), f"member {m}"


def path_refs(lkh: LKH, member: int) -> set[KeyRef]:
    """The refs of every key on a member's path, leaf included."""
    node = lkh._leaves[MemberId(member)]
    refs = set()
    while node is not None:
        refs.add(node.ref)
        node = node.parent  # type: ignore[assignment]
    return refs


def replay(lkh: LKH, member: MemberId, outcomes: list[RekeyOutcome]) -> None:
    """An eavesdropping ex-member tries every message it saw."""
    for outcome in outcomes:
        for msg in outcome.messages:
            lkh.deliver(member, msg)


def forge_wrap(lkh: LKH, epoch: Epoch, payload: tuple[KeyRef, bytes]) -> Wrap:
    """What a current member can build: a new 'group key' under the current one."""
    ref, key = lkh.group_key()
    context = wrap_context(ref, (payload[0],), epoch)
    return Wrap(ref, (payload[0],), wrap(key, payload[1], context, b"\x00" * 12))


# ---------- correct runs ----------


def test_factory_builds_lkh() -> None:
    """make_scheme finds LKH by name."""
    assert isinstance(make_scheme("lkh"), LKH)


def test_init_gives_everyone_their_path() -> None:
    """After init every member holds exactly the keys on its path, and the group key."""
    lkh = make_lkh(16)

    assert lkh.height() == 2  # 16 = 4 * 4
    assert_everyone_in_sync(lkh)
    for m in range(1, 17):
        held = set(lkh.keyring(MemberId(m)).ever_held())
        assert held == path_refs(lkh, m)


def test_init_sends_one_wrap_per_edge() -> None:
    """Every node but the root is wrapped once, under itself as a child, in one
    multicast."""
    lkh = LKH(SchemeConfig(seed=1))
    outcome = lkh.init(ids(*range(1, 11)))

    assert lkh._root is not None
    edges = sum(1 for _ in _nodes(lkh._root)) - 1
    assert (outcome.cost.messages_multicast, outcome.cost.messages_unicast) == (1, 0)
    assert outcome.cost.wraps == edges


def test_a_lone_member_still_has_a_root_above_it() -> None:
    """With one member the root isn't its leaf, so the first join has a place to go."""
    lkh = make_lkh(1)

    assert lkh.height() == 1
    lkh.join(MemberId(2))
    assert lkh.members() == {1, 2}
    assert_everyone_in_sync(lkh)


def test_a_leave_rekeys_the_path_under_the_children() -> None:
    """The worked example: in a binary tree of 8, u3 leaving replaces D, A and R, with
    5 wraps: D under K4, A under C and D, R under A and B."""
    lkh = make_lkh(8, degree=2)
    d = lkh._leaves[MemberId(3)].parent
    assert d is not None and d.parent is not None
    before = {d.ref.node: d.ref.version, d.parent.ref.node: d.parent.ref.version}

    outcome = lkh.leave(MemberId(3))

    assert outcome.cost.wraps == 5
    assert (outcome.cost.messages_multicast, outcome.cost.messages_unicast) == (1, 0)
    for node, version in before.items():
        assert {r for r in lkh._changed if r.node == node} == {
            KeyRef(node, version + 1)
        }
    assert_everyone_in_sync(lkh)


def test_a_join_wraps_each_new_key_under_its_old_one() -> None:
    """A join changes the joiner's path: each new key once under its old version, and
    the whole path for the joiner in one wrap."""
    lkh = make_lkh(8, degree=2)
    lkh.leave(MemberId(3))  # frees a slot next to u4

    outcome = lkh.join(MemberId(9))

    assert outcome.cost.wraps == 3 + 1
    assert outcome.cost.key_encryptions == 3 + 3
    assert (outcome.cost.messages_multicast, outcome.cost.messages_unicast) == (1, 1)
    assert lkh.height() == 3
    assert_everyone_in_sync(lkh)


def test_leave_cost_grows_like_d_log_n() -> None:
    """At 1024 members a leave costs about degree * height wraps, far below Star's
    n - 1."""
    lkh = make_lkh(1024)

    outcome = lkh.leave(MemberId(500))

    assert lkh.height() == 5
    assert outcome.cost.wraps <= 4 * 5


def test_same_seed_same_run() -> None:
    """A seeded run is reproducible down to every message, including batches that
    change several nodes at the same depth."""
    initial = ids(*range(1, 41))
    events = random_events(initial, 120, seed=4, rate=3.0)

    def run() -> list[RekeyOutcome]:
        lkh = LKH(SchemeConfig(seed=9))
        lkh.init(initial)
        return [lkh.apply(b) for b in batch_by_interval(initial, events, 1.0)]

    assert run() == run()


@pytest.mark.parametrize(
    "config",
    [
        SchemeConfig(seed=1),
        SchemeConfig(seed=2, degree=2),
        SchemeConfig(seed=3, degree=3),
        SchemeConfig(seed=4, sign=False, cache=False),
    ],
    ids=["d4", "d2", "d3", "unsigned-uncached"],
)
def test_random_changes_leave_no_findings(config: SchemeConfig) -> None:
    """A long mix of joins, leaves and rejoins passes every check after every event."""
    simulator, verifier = make_group(6, config)
    rng = random.Random(config.seed)
    joined = set(simulator.epochs[-1].members)
    for _ in range(25):
        current = simulator.epochs[-1].members
        former = joined - current
        kinds = (
            [JOIN] + ([LEAVE] if len(current) > 1 else []) + ([REJOIN] * bool(former))
        )
        kind = rng.choice(kinds)
        if kind is JOIN:
            member = MemberId(max(joined) + 1)
        else:
            member = rng.choice(sorted(current if kind is LEAVE else former))
        joined.add(member)
        change(simulator, kind, member)

    assert verifier.violations == set()


@pytest.mark.parametrize("interval", [0.3, 2.0])
def test_batches_leave_no_findings(interval: float) -> None:
    """Batches mixing joins, leaves and rejoins rekey each shared ancestor once and
    pass every check."""
    initial = ids(*range(1, 21))
    verifier = Verifier(secrecy_every_event=False)
    simulator = Simulator(LKH(SchemeConfig(seed=2, degree=2)), [verifier])
    simulator.init(initial)

    events = random_events(initial, 80, seed=7, rate=3.0)
    simulator.run(batch_by_interval(initial, events, interval))
    verifier.check_history(simulator.scheme, simulator.transcript, simulator.epochs)

    assert verifier.violations == set()


def test_leaver_cannot_get_later_keys() -> None:
    """A leaver who replays every later message stays on the key it left with."""
    lkh = make_lkh(16)
    leaver = MemberId(5)
    before = lkh.member_group_key(leaver)
    outcomes = [lkh.leave(leaver), lkh.join(MemberId(20)), lkh.leave(MemberId(9))]

    replay(lkh, leaver, outcomes)

    assert lkh.member_group_key(leaver) == before
    assert lkh.group_key()[1] not in lkh.keyring(leaver).ever_held().values()


def test_joiner_cannot_read_older_keys() -> None:
    """A joiner who replays earlier messages learns no key from before it joined."""
    lkh = make_lkh(8)
    old_outcomes = [lkh.leave(MemberId(2)), lkh.join(MemberId(9))]
    old_key = lkh.group_key()[1]
    joiner = MemberId(10)

    lkh.join(joiner)
    replay(lkh, joiner, old_outcomes)

    assert old_key not in lkh.keyring(joiner).ever_held().values()
    assert lkh.member_group_key(joiner) == lkh.group_key()


def test_rejoiner_gets_a_new_leaf() -> None:
    """A rejoiner gets a new node and key, never its old leaf back."""
    lkh = make_lkh(8)
    old_leaf = lkh._leaves[MemberId(3)].ref
    lkh.leave(MemberId(3))

    lkh.rejoin(MemberId(3))

    assert lkh._leaves[MemberId(3)].ref.node != old_leaf.node
    assert lkh.member_group_key(MemberId(3)) == lkh.group_key()


# ---------- tree shape ----------


def test_a_join_fills_the_shallowest_free_slot() -> None:
    """With 10 members the root is full but its children aren't, so a joiner goes
    under the first of them and the height stays the same."""
    lkh = make_lkh(10)
    assert lkh._root is not None
    first_child = lkh._root.children[0]

    lkh.join(MemberId(11))

    assert lkh._leaves[MemberId(11)].parent is first_child
    assert lkh.height() == 2


def test_a_full_tree_splits_its_shallowest_leaf() -> None:
    """With 16 members every node is full, so the first leaf becomes a new node holding
    it and the joiner."""
    lkh = make_lkh(16)
    first_leaf = lkh._leaves[MemberId(1)]

    outcome = lkh.join(MemberId(17))

    split = lkh._leaves[MemberId(17)].parent
    assert split is not None and first_leaf.parent is split
    assert split.ref.version == 0 and len(split.children) == 2
    assert lkh.height() == 3
    # the new node goes once under u1's leaf key, plus 2 old-key wraps and 1 unicast
    assert outcome.cost.wraps == 1 + 2 + 1
    assert_everyone_in_sync(lkh)


def test_a_node_left_empty_is_removed() -> None:
    """In a binary tree, u3 and u4 leaving together empties D, which is removed and
    gets no new key."""
    lkh = make_lkh(8, degree=2)
    d = lkh._leaves[MemberId(3)].parent
    assert d is not None

    outcome = lkh.apply(batch((LEAVE, 3), (LEAVE, 4)))

    assert lkh._root is not None
    assert d not in set(_nodes(lkh._root))
    assert all(r.node != d.ref.node for r in lkh._changed)
    assert outcome.cost.wraps == 1 + 2  # A under C, R under A and B
    assert_everyone_in_sync(lkh)


def test_rekeying_goes_deepest_first() -> None:
    """In the multicast, every changed key comes after the keys it is wrapped under,
    so a member can open the whole message in one pass."""
    lkh = make_lkh(64)
    outcome = lkh.apply(batch((LEAVE, 1), (LEAVE, 40), (JOIN, 70)))

    payload_nodes = [w.payloads[0].node for w in outcome.messages[0].wraps]
    assert lkh._root is not None
    depth = {n.ref.node: _depth(n) for n in _nodes(lkh._root)}
    depths = [depth[node] for node in payload_nodes]
    assert depths == sorted(depths, reverse=True)


def test_a_degree_below_two_is_refused() -> None:
    """A tree of degree 1 would be a chain, so it fails at once."""
    with pytest.raises(ValueError, match="degree"):
        LKH(SchemeConfig(degree=1))


# ---------- injected faults ----------


@pytest.mark.parametrize(
    ("fault", "expected"),
    [
        (Fault.NONE, set()),
        (Fault.STALE_KEY_REUSE, {Check.KEY_REUSE, Check.SECRECY}),
        (Fault.WRAP_UNDER_DEPARTED, {Check.SECRECY}),
        (Fault.SKIP_ANCESTOR, {Check.SECRECY}),
    ],
)
def test_the_verifier_reports_each_fault(fault: Fault, expected: set[Check]) -> None:
    """Two leaves and a join are enough for the verifier to catch each fault."""
    simulator, verifier = make_group(16, SchemeConfig(seed=1, fault=fault))

    change(simulator, LEAVE, 2)
    change(simulator, JOIN, 17)
    change(simulator, LEAVE, 9)

    assert {v.check for v in verifier.violations} == expected


def test_a_skipped_ancestor_lets_the_leaver_follow_the_path() -> None:
    """The leaver's parent keeps its key, so the new keys above it reach the leaver."""
    lkh = make_lkh(16, fault=Fault.SKIP_ANCESTOR)
    outcome = lkh.leave(MemberId(2))

    replay(lkh, MemberId(2), [outcome])

    assert lkh.member_group_key(MemberId(2)) == lkh.group_key()


def test_a_tgdh_fault_is_refused() -> None:
    """Asking for a fault LKH can't inject fails at once instead of running clean."""
    with pytest.raises(ValueError, match="does not support fault"):
        LKH(SchemeConfig(fault=Fault.NO_SPONSOR_REFRESH))


# ---------- rejected messages ----------


def test_replay_and_misaddressed_messages_are_rejected() -> None:
    """Old, someone else's, or for a member who never joined: nothing changes."""
    lkh = make_lkh(8)
    outcome = lkh.join(MemberId(9))
    multicast, unicast = outcome.messages

    assert not lkh.deliver(MemberId(1), multicast).accepted  # already done
    assert not lkh.deliver(MemberId(1), unicast).accepted  # meant for 9
    assert not lkh.deliver(MemberId(77), multicast).accepted  # never joined


def test_member_cannot_act_as_controller() -> None:
    """A member's own signature isn't the controller's, under either sender."""
    lkh = make_lkh(8)
    epoch = Epoch(lkh.epoch + 1)
    root = lkh.group_key()[0].node
    fake = forge_wrap(lkh, epoch, (KeyRef(root, 999), b"\x00" * 32))
    msg = RekeyMessage(epoch, sender=MemberId(1), wraps=(fake,))

    assert not lkh.deliver(MemberId(2), lkh._signed(msg)).accepted
    forged = replace(msg, sender=None, signature=lkh._signed(msg).signature)
    assert not lkh.deliver(MemberId(2), forged).accepted


def test_without_signatures_a_forged_key_is_accepted() -> None:
    """Shows why signing matters (experiment 6)."""
    lkh = make_lkh(8, sign=False)
    ref, _ = lkh.group_key()
    fake_ref, fake_key = KeyRef(ref.node, ref.version + 1), b"\x01" * 32
    epoch = Epoch(lkh.epoch + 1)
    msg = RekeyMessage(
        epoch, sender=None, wraps=(forge_wrap(lkh, epoch, (fake_ref, fake_key)),)
    )

    assert lkh.deliver(MemberId(2), msg).accepted
    assert lkh.member_group_key(MemberId(2)) == (fake_ref, fake_key)


# ---------- snapshots ----------


def test_snapshot_shows_the_last_leave() -> None:
    """After u3 leaves, the changed nodes are its old path, u4 holds all of them, the
    arrows match the wraps, and keys appear only as fingerprints."""
    lkh = make_lkh(8, degree=2)
    outcome = lkh.leave(MemberId(3))
    _, root_key = lkh.group_key()

    snap = lkh.snapshot(viewer=MemberId(4))

    assert snap.scheme == "lkh" and snap.epoch == 1
    assert snap.members == (1, 2, 4, 5, 6, 7, 8)
    changed = {n.id for n in snap.nodes if n.changed}
    assert changed == {r.node for r in lkh._changed} and len(changed) == 3
    assert all(n.held for n in snap.nodes if n.changed)
    root = next(n for n in snap.nodes if n.id == snap.root)
    assert root.size == 7 and root.parent is None
    assert root_key.hex() not in repr(snap)
    assert len(snap.wrap_edges) == outcome.cost.key_encryptions
    assert snap.last_event == "leave u3"
