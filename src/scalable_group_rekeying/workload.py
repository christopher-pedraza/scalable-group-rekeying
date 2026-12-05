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
- A member may appear only once in a batch. When it has two events in one window
  (say a join then a leave), the later one waits for the next window, and so does
  every event of that member after it, so its events keep their order. Nothing is
  dropped, so a later rejoin stays valid, and the extra wait counts toward the
  vulnerability window that experiment 3 measures.
- A leave that would remove the last member who was there before the batch also
  waits for the next window.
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
    """Collects the events of each interval into one batch, applied at its end.

    Empty intervals give no batch. Every batch is accepted by apply():
    - no member appears twice: a member's second event in a window, and every event
      of that member after it, waits for the next window
    - at least one current member stays: a leave that would break this waits too
    - no event is later than t_apply

    Raises ValueError if interval isn't positive, the events aren't in time order or
    aren't a valid sequence for a group that starts with `initial`.
    """
    # Refuse input the windows can't be built from
    if interval <= 0:
        raise ValueError("interval must be positive")
    if any(b.time < a.time for a, b in pairwise(events)):
        raise ValueError("events must be in time order")

    # Track the membership as each batch is applied, to know what is valid next
    current = set(initial)  # members after the batches built so far
    known = set(initial)  # everyone who was ever a member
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

        # Take each member's first waiting event. A later event of a member that was
        # already taken or deferred waits, and so does a leave that would remove the
        # last member who was there before this batch
        chosen: list[Event] = []
        deferred: list[Event] = []
        taken: set[MemberId] = set()
        leaving: set[MemberId] = set()
        for event in waiting:
            if event.member in taken:
                deferred.append(event)
                continue
            taken.add(event.member)
            if event.kind is EventKind.LEAVE and current - leaving <= {event.member}:
                deferred.append(event)
                continue
            if not _valid(event, current, known):
                raise ValueError(f"event {event.seq} is not valid: {event.kind}")
            chosen.append(event)
            if event.kind is EventKind.LEAVE:
                leaving.add(event.member)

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
        elif i >= len(events):
            raise ValueError("some events can never be applied")
        waiting = deferred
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
