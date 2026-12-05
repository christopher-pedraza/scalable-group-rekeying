"""Tests for the workload generator: random events and batching by interval."""

import pytest

from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.star import Star
from scalable_group_rekeying.types import (
    Batch,
    Event,
    EventKind,
    MemberId,
    SchemeConfig,
)
from scalable_group_rekeying.verifier import Verifier, Violation
from scalable_group_rekeying.workload import batch_by_interval, random_events

JOIN, LEAVE, REJOIN = EventKind.JOIN, EventKind.LEAVE, EventKind.REJOIN


def ids(*numbers: int) -> list[MemberId]:
    """Member ids from plain numbers."""
    return [MemberId(n) for n in numbers]


def group(size: int) -> list[MemberId]:
    """Members 1 to size."""
    return ids(*range(1, size + 1))


def event(seq: int, kind: EventKind, member: int, time: float) -> Event:
    """One event, written briefly."""
    return Event(seq, kind, MemberId(member), time)


def run_on_star(initial: list[MemberId], batches: list[Batch]) -> set[Violation]:
    """Applies the batches to a real Star under the verifier and returns what it
    found. apply() raises if any batch is invalid."""
    verifier = Verifier(secrecy_every_event=False)
    simulator = Simulator(Star(SchemeConfig(seed=1)), [verifier])
    simulator.init(initial)
    simulator.run(batches)
    verifier.check_history(simulator.scheme, simulator.transcript, simulator.epochs)
    return verifier.violations


def summary(batches: list[Batch]) -> list[tuple[float, list[str]]]:
    """Each batch as (t_apply, ["join u9", ...]), for readable assertions."""
    return [(b.t_apply, [f"{e.kind} u{e.member}" for e in b.events]) for b in batches]


# ---------- random_events ----------


def test_same_seed_same_events() -> None:
    """The seed alone decides the events, so every scheme gets identical input."""
    assert random_events(group(8), 50, seed=3) == random_events(group(8), 50, seed=3)


def test_different_seed_different_events() -> None:
    """Changing the seed changes the run."""
    assert random_events(group(8), 50, seed=3) != random_events(group(8), 50, seed=4)


def test_seq_time_and_new_ids() -> None:
    """seq continues from the initial joins, time never goes back, and every join
    gets an id nobody had before, in increasing order."""
    events = random_events(group(5), 300, seed=1)

    assert [e.seq for e in events] == list(range(5, 305))
    assert events[0].time > 0
    assert all(a.time <= b.time for a, b in zip(events, events[1:], strict=False))
    joined = [e.member for e in events if e.kind is JOIN]
    assert joined == sorted(joined)
    assert min(joined) == 6 and len(set(joined)) == len(joined)


def test_every_event_is_valid_for_star() -> None:
    """Applied one by one to a real scheme, no event is refused and the verifier
    finds nothing."""
    initial = group(10)
    events = random_events(initial, 120, seed=2)

    assert run_on_star(initial, [Batch.single(e) for e in events]) == set()


def test_all_three_kinds_happen() -> None:
    """A long run has joins, leaves and rejoins, which the secrecy experiments need."""
    kinds = {e.kind for e in random_events(group(10), 200, seed=1)}

    assert kinds == {JOIN, LEAVE, REJOIN}


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_group_size_stays_near_the_start(seed: int) -> None:
    """The pull toward the starting size keeps the average size of 256 members within
    10% over 5000 events, so cost at a given n is measured at about n. (Single
    moments stray further: the spread is about sqrt(n) members, and over a long run
    the extremes reach about three times that.)"""
    size, total = 256, 0
    events = random_events(group(256), 5000, seed=seed)
    for e in events:
        size += -1 if e.kind is LEAVE else 1
        total += size

    assert total / len(events) == pytest.approx(256, rel=0.1)


def test_a_group_of_one_never_becomes_empty() -> None:
    """A lone member never leaves, so the first event is a join and the size never
    reaches zero."""
    events = random_events(group(1), 300, seed=5)
    size, sizes = 1, []
    for e in events:
        size += -1 if e.kind is LEAVE else 1
        sizes.append(size)

    assert events[0].kind is JOIN
    assert min(sizes) >= 1


def test_rate_sets_how_busy_the_group_is() -> None:
    """With `rate` events per time unit, 2000 events take about 2000 / rate."""
    events = random_events(group(10), 2000, seed=1, rate=4.0)

    assert events[-1].time == pytest.approx(2000 / 4.0, rel=0.1)


@pytest.mark.parametrize(
    ("initial", "rate"),
    [([], 1.0), (group(3), 0.0), (group(3), -1.0)],
    ids=["no-members", "zero-rate", "negative-rate"],
)
def test_bad_arguments_are_refused(initial: list[MemberId], rate: float) -> None:
    """A group with no members, or a rate that isn't positive, fails at once."""
    with pytest.raises(ValueError):
        random_events(initial, 10, seed=1, rate=rate)


# ---------- batch_by_interval ----------


def final_members(initial: list[MemberId], events: list[Event]) -> set[MemberId]:
    """Who is in the group once every event has happened."""
    members = set(initial)
    for e in events:
        if e.kind is LEAVE:
            members.discard(e.member)
        else:
            members.add(e.member)
    return members


@pytest.mark.parametrize("interval", [0.1, 1.0, 5.0, 1000.0])
def test_batches_are_accepted_by_star(interval: float) -> None:
    """For short and long intervals alike: a real scheme accepts every batch, the
    verifier finds nothing, the group ends with the right members, and every event
    is applied at the end of its own window or cancelled, never early or later."""
    initial = group(10)
    events = random_events(initial, 120, seed=3, rate=2.0)

    batches = batch_by_interval(initial, events, interval)

    assert run_on_star(initial, batches) == set()
    assert final_members(initial, [e for b in batches for e in b.events]) == (
        final_members(initial, events)
    )
    applied = [e.seq for b in batches for e in b.events]
    assert len(applied) == len(set(applied)) <= len(events)
    assert all(b.events for b in batches)
    for b in batches:  # every batch is applied at the end of its events' window
        assert b.t_apply / interval == pytest.approx(round(b.t_apply / interval))
        assert all(b.t_apply - interval <= e.time < b.t_apply for e in b.events)
    t_applies = [b.t_apply for b in batches]
    assert t_applies == sorted(set(t_applies))


def test_a_join_and_leave_in_one_window_cancel() -> None:
    """u9 joins and leaves inside [0, 2), so it never gets a key. u2 leaves in the
    same window and rejoins in the next."""
    events = [
        event(4, JOIN, 9, 0.4),
        event(5, LEAVE, 2, 0.9),
        event(6, LEAVE, 9, 1.5),
        event(7, REJOIN, 2, 3.2),
        event(8, JOIN, 10, 5.1),
    ]

    batches = batch_by_interval(group(4), events, 2.0)

    assert summary(batches) == [
        (2.0, ["leave u2"]),
        (4.0, ["rejoin u2"]),
        (6.0, ["join u10"]),
    ]
    assert run_on_star(group(4), batches) == set()


def test_a_leave_and_rejoin_in_one_window_cancel() -> None:
    """u3 leaves and comes back inside [0, 1): it never leaves, and the window gives
    no batch at all."""
    events = [event(4, LEAVE, 3, 0.2), event(5, REJOIN, 3, 0.6)]

    assert batch_by_interval(group(4), events, 1.0) == []


def test_a_member_gets_its_first_event_when_its_state_changes() -> None:
    """u5 joins, leaves and rejoins in one window: it ends in, so the batch holds its
    first event, the join (a rejoin would be invalid for a brand-new member). u2
    leaves, rejoins and leaves: it ends out, so it gets its first leave, and its
    window counts from that request."""
    events = [
        event(4, JOIN, 5, 0.1),
        event(5, LEAVE, 2, 0.15),
        event(6, LEAVE, 5, 0.2),
        event(7, REJOIN, 2, 0.25),
        event(8, REJOIN, 5, 0.3),
        event(9, LEAVE, 2, 0.35),
    ]

    batches = batch_by_interval(group(4), events, 1.0)

    assert [(b.t_apply, [e.seq for e in b.events]) for b in batches] == [(1.0, [4, 5])]
    assert summary(batches) == [(1.0, ["join u5", "leave u2"])]
    assert run_on_star(group(4), batches) == set()


def test_a_rejoin_after_a_cancelled_join_is_a_join() -> None:
    """u9's join and leave cancel in [0, 1), so the group never had it: its rejoin in
    the next window is applied as a first join."""
    events = [
        event(4, JOIN, 9, 0.2),
        event(5, LEAVE, 9, 0.4),
        event(6, REJOIN, 9, 1.5),
    ]

    batches = batch_by_interval(group(4), events, 1.0)

    assert summary(batches) == [(2.0, ["join u9"])]
    assert batches[0].events[0].seq == 6
    assert run_on_star(group(4), batches) == set()


def test_the_last_member_waits_to_leave() -> None:
    """u1 is the only member before the batch, so it can't leave in the same batch
    as u2 joins: apply() counts only members from before the batch."""
    events = [event(1, JOIN, 2, 0.2), event(2, LEAVE, 1, 0.5)]

    batches = batch_by_interval(group(1), events, 1.0)

    assert summary(batches) == [(1.0, ["join u2"]), (2.0, ["leave u1"])]
    assert run_on_star(group(1), batches) == set()


def test_empty_windows_give_no_batch() -> None:
    """Nothing happens between 1 and 9, so there are only two batches."""
    events = [event(3, JOIN, 4, 0.5), event(4, LEAVE, 4, 9.5)]

    batches = batch_by_interval(group(3), events, 1.0)

    assert [b.t_apply for b in batches] == [1.0, 10.0]


def test_an_event_on_a_boundary_goes_to_the_next_window() -> None:
    """Windows are [kT, (k+1)T), so an event at exactly 2.0 belongs to [2, 4)."""
    batches = batch_by_interval(group(3), [event(3, JOIN, 4, 2.0)], 2.0)

    assert [b.t_apply for b in batches] == [4.0]


def test_no_events_give_no_batches() -> None:
    """An empty workload is valid and gives nothing to apply."""
    assert batch_by_interval(group(3), [], 1.0) == []


@pytest.mark.parametrize(
    ("events", "interval"),
    [
        ([event(3, JOIN, 4, 0.5)], 0.0),
        ([event(3, JOIN, 4, 0.5), event(4, JOIN, 5, 0.2)], 1.0),
        ([event(3, LEAVE, 9, 0.5)], 1.0),
        ([event(3, JOIN, 2, 0.5)], 1.0),
        ([event(3, REJOIN, 1, 0.5)], 1.0),
    ],
    ids=[
        "zero-interval",
        "out-of-order",
        "leave-of-a-stranger",
        "join-of-a-member",
        "rejoin-of-a-member",
    ],
)
def test_bad_input_is_refused(events: list[Event], interval: float) -> None:
    """A non-positive interval, events out of time order, or events that aren't a
    valid sequence for the group fail with a clear error, not inside apply()."""
    with pytest.raises(ValueError):
        batch_by_interval(group(3), events, interval)
