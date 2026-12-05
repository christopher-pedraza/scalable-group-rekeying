# @Zeyad

"""Seeded membership workloads. The same arguments give the same events, so every
scheme is compared on identical input. This module only builds the input; it runs
nothing.

EVENTS (random_events)
- Arrivals are a Poisson process: the gap before each event is exponential, with
  `rate` events per time unit on average.
- The group grows with probability target / (target + size), where target is the
  starting size. That pulls the size back toward where it started, so "the cost at
  n" stays meaningful over a long run (a fair coin would let the size wander).
- Of the events that grow the group, REJOIN_SHARE bring back a former member, when
  there is one; the rest are brand-new joins.
- A group of one always grows, so it never becomes empty.

BATCHES (batch_by_interval)
- Window k is [kT, (k+1)T). Its events form one batch, applied at t_apply = (k+1)T.
- A member's events in one window are combined into their net effect, as in batch
  rekeying (Li et al.): only whether it is in the group at the end of the window
  matters. If that is where it started (join then leave, or leave then rejoin), its
  events cancel and the batch holds nothing for it. Otherwise the batch holds its
  first event of the window, which has the right kind for its state at the start
  (a leave if it was in, a join or rejoin if it was out). A rejoin of a member whose
  only earlier stay cancelled out becomes a join, since the group never had it. So
  every event is applied
  at the end of the window it falls in, and a leaver keeps access for at most T.
- A leave that would remove the last member who was there before the batch waits for
  the next window, with the rest of that member's events: the new key needs someone
  who stays to be sent to.
- Empty windows give no batch.
"""

import random
from collections.abc import Sequence
from itertools import pairwise

from scalable_group_rekeying.types import Batch, Event, EventKind, MemberId

REJOIN_SHARE = 0.2  # of the events that grow the group, how many bring back a member


def random_events(
    initial: Sequence[MemberId], n_events: int, seed: int, *, rate: float = 1.0
) -> list[Event]:
    """Returns n_events valid events for a group that starts with `initial`.

    - seq counts up from len(initial), because init() uses the numbers before it
    - time never decreases; `rate` is the average number of events per time unit
    - JOIN uses a new id (>= 1), LEAVE a current member, REJOIN a former member
    - the group never becomes empty
    - randomness comes from its own random.Random(seed)
    """
    # Refuse input that can't describe a group: no members, or no events per time unit
    if not initial:
        raise ValueError("the group needs at least one initial member")
    if rate <= 0:
        raise ValueError("rate must be positive")

    # Simulate the membership while generating, so every event is valid when it
    # happens. The generator is private, so nothing else can shift the sequence
    rng = random.Random(seed)
    current = set(initial)  # in the group right now
    former: set[MemberId] = set()  # left, and could rejoin
    target = len(initial)  # the size the group is pulled back toward
    next_id = max(initial) + 1  # ids are never reused
    time = 0.0
    events: list[Event] = []

    # init() numbers the initial joins 0 .. len(initial) - 1, so seq continues from
    # there. Each event comes an exponential gap after the previous one
    for seq in range(len(initial), len(initial) + n_events):
        time += rng.expovariate(rate)

        # Grow with probability target / (target + size): one half at the start size,
        # less when the group is bigger, more when it is smaller. A group of one
        # always grows, so it never becomes empty
        grow = len(current) == 1 or rng.random() < target / (target + len(current))

        # Shrinking is a leave. Growing brings back a former member REJOIN_SHARE of
        # the time, when there is one, and otherwise adds a brand-new member
        if not grow:
            kind = EventKind.LEAVE
        elif former and rng.random() < REJOIN_SHARE:
            kind = EventKind.REJOIN
        else:
            kind = EventKind.JOIN

        # Pick the member and update the membership. Sets are sorted before choosing
        # because their order isn't guaranteed, and the seed must give the same pick
        if kind is EventKind.JOIN:
            member = MemberId(next_id)
            next_id += 1
            current.add(member)
        elif kind is EventKind.LEAVE:
            member = rng.choice(sorted(current))
            current.remove(member)
            former.add(member)
        else:
            member = rng.choice(sorted(former))
            former.remove(member)
            current.add(member)
        events.append(Event(seq, kind, member, time))
    return events


def batch_by_interval(
    initial: Sequence[MemberId], events: Sequence[Event], interval: float
) -> list[Batch]:
    """Collects the events of each interval into one batch, applied at its end, with
    each member's events in the window combined into their net effect.

    Empty intervals give no batch, and neither does an interval whose events all
    cancel. Every batch is accepted by apply():
    - no member appears twice: a member gets at most one event, its first of the
      window, and none if its events cancel out
    - at least one current member stays: a leave that would break this waits for the
      next window, with the rest of that member's events
    - no event is later than t_apply

    Raises ValueError if interval isn't positive, the events aren't in time order or
    aren't a valid sequence for a group that starts with `initial`.
    """
    # Refuse input the windows can't be built from. Checking the whole sequence first
    # means every member's events in a window start from its state in the group
    if interval <= 0:
        raise ValueError("interval must be positive")
    if any(b.time < a.time for a, b in pairwise(events)):
        raise ValueError("events must be in time order")
    current = set(initial)
    known = set(initial)
    for event in events:
        if not _valid(event, current, known):
            raise ValueError(f"event {event.seq} is not valid: {event.kind}")
        if event.kind is EventKind.LEAVE:
            current.discard(event.member)
        else:
            current.add(event.member)
            known.add(event.member)

    current = set(initial)  # members after the batches built so far
    known = set(initial)  # everyone the batches built so far ever added
    batches: list[Batch] = []
    waiting: list[Event] = []  # events not applied yet, oldest first
    i = 0  # next event in `events` not yet moved into `waiting`
    window = 0  # the current window is [window * interval, (window + 1) * interval)

    while i < len(events) or waiting:
        # With nothing left over, jump straight to the window of the next event, so
        # empty windows cost nothing and give no batch
        if not waiting:
            window = max(window, int(events[i].time // interval))
        end = (window + 1) * interval

        # Add the events that happen before the end of this window. Left-over events
        # are older, so they stay in front
        while i < len(events) and events[i].time < end:
            waiting.append(events[i])
            i += 1

        # Each member's events, in order. Dicts keep insertion order, so members come
        # in the order of their first event
        by_member: dict[MemberId, list[Event]] = {}
        for event in waiting:
            by_member.setdefault(event.member, []).append(event)

        # Combine them: a member that ends the window where it started has nothing to
        # apply. Any other gets its first event, whose kind fits its state now. A leave
        # that would remove the last member from before this batch waits
        chosen: list[Event] = []
        deferred: list[Event] = []
        leaving: set[MemberId] = set()
        for member, mine in by_member.items():
            ends_in = mine[-1].kind is not EventKind.LEAVE
            if ends_in == (member in current):
                continue  # its events cancel out
            first = mine[0]
            if first.kind is EventKind.LEAVE:
                if current - leaving <= {member}:
                    deferred.extend(mine)
                    continue
                leaving.add(member)
            elif member not in known:
                # Its earlier join cancelled out, so to the group this is a first join
                first = Event(first.seq, EventKind.JOIN, member, first.time)
            chosen.append(first)

        # Close the window: one batch applied at its end, then update the membership.
        # If nothing could be applied and no new events will come, it never will be
        if chosen:
            batches.append(Batch(tuple(chosen), t_apply=end))
            for event in chosen:
                if event.kind is EventKind.LEAVE:
                    current.discard(event.member)
                else:
                    current.add(event.member)
                    known.add(event.member)
        elif deferred and i >= len(events):
            raise ValueError("some events can never be applied")
        waiting = sorted(deferred, key=lambda e: e.seq)
        window += 1
    return batches


def _valid(event: Event, current: set[MemberId], known: set[MemberId]) -> bool:
    """Whether event is allowed for a group with these members: the same rules
    RekeyScheme._validate applies."""
    match event.kind:
        case EventKind.JOIN:
            return event.member >= 1 and event.member not in known
        case EventKind.LEAVE:
            return event.member in current
        case EventKind.REJOIN:
            return event.member in known and event.member not in current
