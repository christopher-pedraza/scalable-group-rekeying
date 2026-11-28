"""Tests for the TGDH scheme: correct runs, injected faults, rejected messages and
snapshots."""

import hashlib
import json
import random
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from scalable_group_rekeying.crypto import int_to_key, message_bytes, sign
from scalable_group_rekeying.scheme import DeliveryResult, RekeyOutcome
from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.tgdh import TGDH
from scalable_group_rekeying.types import (
    DH_MODP,
    DH_TOY,
    Batch,
    Epoch,
    Event,
    EventKind,
    Fault,
    KeyRef,
    MemberId,
    NodeSnapshot,
    RekeyMessage,
    SchemeConfig,
    Snapshot,
    Wrap,
    to_jsonable,
)
from scalable_group_rekeying.verifier import Check, Verifier, Violation

JOIN, LEAVE, REJOIN = EventKind.JOIN, EventKind.LEAVE, EventKind.REJOIN
REJECTED = DeliveryResult(False, ())
WIDTH = 9  # bytes in a DH_TOY secret or blinded key

Alter = Callable[[RekeyMessage], RekeyMessage]  # turns a genuine message into a bad one


def make_group(
    size: int, config: SchemeConfig | None = None, *, secrecy_every_event: bool = True
) -> tuple[Simulator, Verifier]:
    """A verified simulator holding an initial group of members 1 to size."""
    verifier = Verifier(secrecy_every_event=secrecy_every_event)
    simulator = Simulator(TGDH(config or SchemeConfig(seed=1)), [verifier])
    simulator.init([MemberId(m) for m in range(1, size + 1)])
    return simulator, verifier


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


# ---------- correct runs ----------


@pytest.mark.parametrize("size", [1, 2, 3, 5, 8, 9])
def test_init_works_for_any_group_size(size: int) -> None:
    """Everyone gets the key, in a tree of the smallest possible height, and each
    member sends one message, from left to right."""
    simulator, verifier = make_group(size)

    assert verifier.violations == set()
    assert simulator.scheme.height() == (size - 1).bit_length()
    senders = [message.sender for message in simulator.transcript.rekeys]
    assert senders == list(range(1, size + 1))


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


def test_the_2048_bit_group_works() -> None:
    """The demo's group, with 256-byte values. The history is checked only once, at
    the end, because that check is slow here."""
    simulator, verifier = make_group(
        3, SchemeConfig(seed=1, dh=DH_MODP), secrecy_every_event=False
    )
    change(simulator, JOIN, 4)
    change(simulator, LEAVE, 1)

    verifier.check_history(simulator.scheme, simulator.transcript, simulator.epochs)

    assert verifier.violations == set()


def test_who_sponsors_and_what_gets_sent() -> None:
    """Follows ((1,2),3) through two joins and a leave. A join sends the joiner's leaf
    and then the sponsor's whole tree; a leave sends only the sponsor's path."""
    simulator, verifier = make_group(3)

    def sent(kind: EventKind, member: int) -> list[tuple[int | None, int]]:
        """(sender, number of entries) of each message the event produces."""
        outcome = change(simulator, kind, member)
        return [(m.sender, len(m.blinded)) for m in outcome.messages]

    # ((1,2),(3,4)): 4 pairs with 3, which sponsors and sends all 7 nodes
    assert sent(JOIN, 4) == [(4, 1), (3, 7)]
    assert simulator.scheme.height() == 2
    # (((1,2),(3,4)),5): the tree is full, so 5 pairs with the root and it grows
    assert sent(JOIN, 5) == [(5, 1), (4, 9)]
    assert simulator.scheme.height() == 3
    # (((1,2),3),5): 3 moves up, sponsors and sends its 3 nodes
    assert sent(LEAVE, 4) == [(3, 3)]
    assert verifier.violations == set()


def test_group_can_shrink_to_one_member_and_grow_again() -> None:
    """A lone member's leaf is also the root, so it is published without a bk."""
    simulator, verifier = make_group(3)
    change(simulator, LEAVE, 1)

    [message] = change(simulator, LEAVE, 2).messages

    assert [entry.bk for entry in message.blinded] == [b""]
    assert simulator.scheme.height() == 0
    change(simulator, REJOIN, 1)
    change(simulator, JOIN, 4)
    assert verifier.violations == set()


# ---------- injected faults ----------


@pytest.mark.parametrize("fault", [Fault.NONE, Fault.NO_SPONSOR_REFRESH])
def test_sponsor_keeping_its_share_brings_back_an_old_key(fault: Fault) -> None:
    """A join followed by that member leaving restores the tree of epoch 0. Only a new
    sponsor share makes its key different."""
    simulator, verifier = make_group(4, SchemeConfig(seed=1, fault=fault))
    broken = fault is Fault.NO_SPONSOR_REFRESH

    change(simulator, JOIN, 5)
    change(simulator, LEAVE, 5)

    first, last = simulator.epochs[0], simulator.epochs[2]
    assert (last.group_key == first.group_key) == broken
    finding = Violation(Check.KEY_REUSE, Epoch(2), None, "same group key as epoch 0")
    assert (finding in verifier.violations) == broken
    expected = {Check.KEY_REUSE} if broken else set()
    assert {v.check for v in verifier.violations} == expected


@pytest.mark.parametrize("fault", [Fault.NONE, Fault.STALE_KEY_REUSE])
def test_rejoiner_reusing_its_share_is_reported(fault: Fault) -> None:
    """Nothing is wrong until the member comes back with the share it had before."""
    simulator, verifier = make_group(4, SchemeConfig(seed=1, fault=fault))
    change(simulator, LEAVE, 4)
    assert verifier.violations == set()

    change(simulator, REJOIN, 4)

    found = {(v.check, v.epoch) for v in verifier.violations}
    assert found == ({(Check.KEY_REUSE, 2)} if fault is not Fault.NONE else set())


@pytest.mark.parametrize("fault", [Fault.WRAP_UNDER_DEPARTED, Fault.SKIP_ANCESTOR])
def test_faults_of_other_schemes_are_refused(fault: Fault) -> None:
    """Asking for a fault TGDH can't inject fails at once instead of running clean."""
    with pytest.raises(ValueError, match="does not support"):
        TGDH(SchemeConfig(fault=fault))


# ---------- rejected messages ----------


def as_bk(value: int) -> bytes:
    """A number as a blinded key of the toy group."""
    return int_to_key(value, WIDTH)


OTHER_BK = as_bk(DH_TOY.alpha**2)  # passes every check on its own, but isn't genuine


def edit(msg: RekeyMessage, index: int, **changes: Any) -> RekeyMessage:
    """A copy of msg with some fields of one of its entries replaced.

    A leave lists the sponsor's path, from its leaf (0) to the root (-1). A join lists
    the whole tree, parents first: the root is 0 and the joiner's leaf is -1."""
    entries = list(msg.blinded)
    entries[index] = replace(entries[index], **changes)
    return replace(msg, blinded=tuple(entries))


def withhold(
    monkeypatch: pytest.MonkeyPatch,
    kind: EventKind,
    member: int,
    victim: int,
    *,
    signed: bool = False,
) -> tuple[TGDH, RekeyMessage]:
    """Starts a group of 8 and applies one event, keeping the sponsor's message from
    victim. Returns the scheme and that message, for the test to deliver by hand.

    Signing is off by default, so that a bad message is wrong only in what the test
    changes."""
    scheme = TGDH(SchemeConfig(seed=1, sign=signed))
    scheme.init([MemberId(m) for m in range(1, 9)])
    deliver = scheme.deliver

    def intercept(to: MemberId, msg: RekeyMessage) -> DeliveryResult:
        """Delivers everything except the sponsor's message to victim."""
        if to == victim and len(msg.blinded) > 1:  # a joiner sends only one entry
            return REJECTED
        return deliver(to, msg)

    with monkeypatch.context() as patch:
        patch.setattr(scheme, "deliver", intercept)
        outcome = scheme.apply(Batch.single(Event(100, kind, MemberId(member))))
    return scheme, outcome.messages[-1]


def assert_rejected_then_recovers(
    scheme: TGDH, victim: int, bad: RekeyMessage, genuine: RekeyMessage
) -> None:
    """The bad message changes nothing, so the genuine one still works afterwards."""
    member = MemberId(victim)
    ring = scheme.keyring(member)
    before = (len(ring.history), scheme.member_group_key(member))

    assert scheme.deliver(member, bad) == REJECTED

    assert (len(ring.history), scheme.member_group_key(member)) == before
    assert scheme.deliver(member, genuine).accepted
    assert scheme.member_group_key(member) == scheme.group_key()


# what member 1 may be sent after member 8 leaves and member 7 sponsors
BAD_FOR_A_MEMBER: dict[str, Alter] = {
    "another epoch": lambda m: replace(m, epoch=Epoch(m.epoch + 1)),
    "for someone else": lambda m: replace(m, recipient=MemberId(2)),
    "no sender": lambda m: replace(m, sender=None),
    # only the root, which is on member 2's path too, so just the sender is wrong
    "not the sponsor": lambda m: replace(m, sender=MemberId(2), blinded=m.blinded[-1:]),
    "carries a wrap": lambda m: replace(m, wraps=(Wrap(KeyRef(0, 0), (), b""),)),
    "no entries": lambda m: replace(m, blinded=()),
    "repeated entry": lambda m: replace(m, blinded=m.blinded + m.blinded[:1]),
    "unknown node": lambda m: edit(m, 0, node=KeyRef(999, 0)),
    "old version": lambda m: edit(m, 0, node=KeyRef(m.blinded[0].node.node, 0)),
    "children swapped": lambda m: edit(m, -1, children=m.blinded[-1].children[::-1]),
    "wrong member": lambda m: edit(m, 0, member=MemberId(2)),
    "bk of 0": lambda m: edit(m, 0, bk=as_bk(0)),
    "bk of 1": lambda m: edit(m, 0, bk=as_bk(1)),
    "bk of p - 1": lambda m: edit(m, 0, bk=as_bk(DH_TOY.p - 1)),
    "bk too wide": lambda m: edit(m, 0, bk=b"\x00" + m.blinded[0].bk),
    "root with a bk": lambda m: edit(m, -1, bk=OTHER_BK),
    # nothing from the first entry may be kept when a later one fails
    "good entry, then a bad one": lambda m: edit(
        edit(m, 0, bk=OTHER_BK), -1, bk=OTHER_BK
    ),
}


@pytest.mark.parametrize("alter", BAD_FOR_A_MEMBER.values(), ids=BAD_FOR_A_MEMBER)
def test_member_rejects_a_bad_message(
    alter: Alter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An existing member checks each message against its own tree."""
    scheme, genuine = withhold(monkeypatch, LEAVE, 8, victim=1)

    assert_rejected_then_recovers(scheme, 1, alter(genuine), genuine)


# what member 9 may be sent when it joins and member 8 sponsors
BAD_FOR_A_JOINER: dict[str, Alter] = {
    "no entries": lambda m: replace(m, blinded=()),
    "a node missing": lambda m: replace(m, blinded=m.blinded[:-2] + m.blinded[-1:]),
    "a stranger in the tree": lambda m: edit(m, 4, member=MemberId(99)),
    "a member twice": lambda m: edit(m, 4, member=MemberId(2)),
    "not the bk it sent": lambda m: edit(m, -1, bk=OTHER_BK),
    "placed on the left": lambda m: edit(m, 0, children=m.blinded[0].children[::-1]),
    "wrong parent id": lambda m: edit(m, 0, node=KeyRef(999, 0)),
    "wrong leaf id": lambda m: edit(
        edit(m, -1, node=KeyRef(999, 0)),
        0,
        children=(m.blinded[0].children[0], KeyRef(999, 0)),
    ),
    "not from the sponsor": lambda m: replace(m, sender=MemberId(1)),
    "root with a bk": lambda m: edit(m, 0, bk=OTHER_BK),
}


@pytest.mark.parametrize("alter", BAD_FOR_A_JOINER.values(), ids=BAD_FOR_A_JOINER)
def test_joiner_rejects_a_bad_tree(
    alter: Alter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A joiner has no tree yet, so it checks against what it was told."""
    scheme, genuine = withhold(monkeypatch, JOIN, 9, victim=9)

    assert_rejected_then_recovers(scheme, 9, alter(genuine), genuine)


def test_member_rejects_a_bk_that_contradicts_the_one_it_has(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Member 1 got the joiner's bk from the joiner, so the sponsor's must match."""
    scheme, genuine = withhold(monkeypatch, JOIN, 9, victim=1)

    assert_rejected_then_recovers(scheme, 1, edit(genuine, -1, bk=OTHER_BK), genuine)


@pytest.mark.parametrize(
    ("kind", "member", "victim", "entry"),
    [(LEAVE, 8, 1, 0), (JOIN, 9, 9, 4)],
    ids=["member", "joiner"],
)
@pytest.mark.parametrize("case", ["unsigned", "altered", "signed by another member"])
def test_bad_signature_is_rejected(
    case: str,
    kind: EventKind,
    member: int,
    victim: int,
    entry: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each bad message passes every other check, so only the signature stops it."""
    scheme, genuine = withhold(monkeypatch, kind, member, victim, signed=True)
    other_key = scheme.signing_key(MemberId(2))
    assert other_key is not None
    if case == "unsigned":
        bad = replace(genuine, signature=b"")
    elif case == "altered":  # a different bk under the genuine signature
        bad = edit(genuine, entry, bk=OTHER_BK)
    else:
        bad = replace(genuine, signature=sign(other_key, message_bytes(genuine)))

    assert_rejected_then_recovers(scheme, victim, bad, genuine)


def test_member_does_not_complete_without_the_root_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A member can compute the root secret before the root is published. It must wait,
    because the verifier needs that entry to follow who can derive the key."""
    scheme, genuine = withhold(monkeypatch, LEAVE, 8, victim=1)
    victim = MemberId(1)
    old_key = scheme.member_group_key(victim)
    without_root = replace(genuine, blinded=genuine.blinded[:-1])

    result = scheme.deliver(victim, without_root)

    assert scheme.group_key()[0] in result.learned  # it has the root secret
    assert scheme.member_group_key(victim) == old_key  # but not the new group key
    assert scheme.deliver(victim, genuine).accepted
    assert scheme.member_group_key(victim) == scheme.group_key()


def test_finished_former_and_unknown_members_ignore_messages() -> None:
    """None of them has anything to gain from a message, and none of them raises."""
    simulator, _ = make_group(4)
    scheme = simulator.scheme

    [message] = change(simulator, LEAVE, 4).messages

    for member in (1, 4, 99):  # already finished, just left, never joined
        assert scheme.deliver(MemberId(member), message) == REJECTED
    assert scheme.member_group_key(MemberId(4)) != scheme.group_key()


# ---------- snapshots ----------


def marked(snapshot: Snapshot, flag: str) -> set[str]:
    """The nodes that have flag set, each named by the members under it: "12" is the
    parent of members 1 and 2."""
    by_id = {node.id: node for node in snapshot.nodes}

    def name(node: NodeSnapshot) -> str:
        """The members under node, from left to right."""
        if node.member is not None:
            return str(node.member)
        return "".join(name(by_id[child]) for child in node.children)

    return {name(node) for node in snapshot.nodes if getattr(node, flag)}


def test_snapshot_shows_what_the_viewer_holds() -> None:
    """In ((1,2),(3,4)), member 1 holds its path and needs the bks beside it."""
    simulator, _ = make_group(4)

    snapshot = simulator.scheme.snapshot(MemberId(1))

    assert marked(snapshot, "held") == {"1", "12", "1234"}
    assert marked(snapshot, "on_copath") == {"2", "34"}
    assert snapshot.members == (1, 2, 3, 4)
    assert sorted(node.size for node in snapshot.nodes) == [1, 1, 1, 1, 2, 2, 4]
    root = next(node for node in snapshot.nodes if node.id == snapshot.root)
    assert root.size == 4
    assert root.bk_fp is None  # the root has no blinded key
    assert all(node.bk_fp for node in snapshot.nodes if node is not root)


def test_snapshot_shows_what_the_last_batch_changed() -> None:
    """Everything is new after init. Later, only the sponsor's path and a joiner's leaf
    are."""
    simulator, _ = make_group(4)
    scheme = simulator.scheme
    first = scheme.snapshot()
    assert len(marked(first, "changed")) == 7
    assert marked(first, "is_sponsor") == set()

    change(simulator, LEAVE, 4)  # ((1,2),3)
    after_leave = scheme.snapshot()
    assert marked(after_leave, "changed") == {"3", "123"}
    assert marked(after_leave, "is_sponsor") == {"3"}

    change(simulator, JOIN, 5)  # ((1,2),(3,5))
    after_join = scheme.snapshot()
    assert marked(after_join, "changed") == {"5", "3", "35", "1235"}
    assert marked(after_join, "is_sponsor") == {"3"}
    assert after_join.last_event == "join u5"


def test_snapshot_of_a_former_member_marks_nothing() -> None:
    """Every key a leaver had is gone from the tree or has a new version."""
    simulator, _ = make_group(4)
    change(simulator, LEAVE, 4)

    snapshot = simulator.scheme.snapshot(MemberId(4))

    assert marked(snapshot, "held") == set()
    assert marked(snapshot, "on_copath") == set()


def test_snapshot_is_read_only_and_shows_no_keys() -> None:
    """Drawing the tree costs nothing, learns nothing and reveals only fingerprints."""
    simulator, _ = make_group(4)
    change(simulator, JOIN, 5)
    scheme = simulator.scheme
    rings = [scheme.keyring(MemberId(m)) for m in range(1, 6)]
    held = [len(ring.history) for ring in rings]
    costs = {name: repr(value) for name, value in vars(scheme.counter).items()}

    snapshot = scheme.snapshot(MemberId(1))

    assert snapshot == scheme.snapshot(MemberId(1))
    assert [len(ring.history) for ring in rings] == held
    assert {n: repr(v) for n, v in vars(scheme.counter).items()} == costs
    text = json.dumps(to_jsonable(snapshot))
    keys = [a.key for ring in rings for a in ring.history] + [scheme.group_key()[1]]
    assert not any(key.hex() in text for key in keys)
    root_ref, _ = scheme.group_key()
    root_secret = scheme.keyring(MemberId(1)).get(root_ref)
    assert root_secret is not None
    root = next(node for node in snapshot.nodes if node.id == snapshot.root)
    assert root.key_fp == hashlib.sha256(root_secret).hexdigest()[:8]
