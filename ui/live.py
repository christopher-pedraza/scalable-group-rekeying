# @Zeyad
"""Live experiments: a small, fast version of each of the seven experiments, recorded
as steps that the live page (ui/static/live.html) plays back one by one.

Each step shows one membership change on one or more groups. For every group it gives
the tree before and after the change, who leaves and who joins, and which key was
wrapped under which (the arrows). On top of that, each experiment adds one picture:

- cost bars (experiments 1 and 2),
- a timeline of events and batch windows (experiment 3),
- a "who can read which epoch" grid (experiments 4, 5 and 7), computed like the
  verifier: everything a person can derive from all keys they ever held and the whole
  transcript, then tried on that epoch's probe message,
- a forged message (experiment 6).

Every run takes well under a second, so nothing is precomputed. The full experiments
(experiments/expN_*.py) use groups of up to 1024 members, which cannot be drawn; the
last step of experiments 1 to 3 quotes their result from results/ when it exists.
"""

import json
from collections.abc import Iterable, Sequence
from itertools import combinations, permutations
from pathlib import Path
from typing import Any

from experiments import common
from experiments.exp5_collusion import SCENARIO as COLLUSION_SCENARIO

from scalable_group_rekeying.games import forged_rekey, leaked_key
from scalable_group_rekeying.scheme import RekeyOutcome, RekeyScheme, make_scheme
from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.types import (
    Batch,
    Epoch,
    Event,
    EventKind,
    Fault,
    MemberId,
    SchemeConfig,
    Transcript,
)
from scalable_group_rekeying.verifier import can_read, check_key_reuse, closure
from ui.session import ApiError, Json
from ui.views import snapshot_json

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"
SEED = 1
NAMES = {"star": "Star", "lkh": "LKH", "tgdh": "TGDH"}


# ---- trees and groups ----


def _tree(scheme: RekeyScheme) -> Json:
    """The parts of a snapshot the page draws: nodes and wrap arrows. Fingerprints and
    keys are left out."""
    snap = snapshot_json(scheme.snapshot())
    return {
        "root": snap["root"],
        "nodes": [
            {
                "id": n["id"],
                "parent": n["parent"],
                "children": n["children"],
                "member": n["member"],
                "version": n["version"],
                "changed": n["changed"],
                "sponsor": n["is_sponsor"],
            }
            for n in snap["nodes"]
        ],
        "wraps": [[e["wrapper"], e["payload"]] for e in snap["wrap_edges"]],
    }


def _quiet(tree: Json) -> Json:
    """The same tree with nothing highlighted: for a group that did not rekey."""
    return {
        **tree,
        "nodes": [{**n, "changed": False, "sponsor": False} for n in tree["nodes"]],
        "wraps": [],
    }


class Group:
    """One scheme instance on the page: its title, current tree and running totals.

    Each method returns a panel, which is what the page draws for this group in one
    step: the tree before and after, who leaves and joins, and the cost."""

    def __init__(self, title: str, kind: str, config: SchemeConfig) -> None:
        self.title = title
        self.kind = kind  # star, lkh or tgdh
        self.scheme = make_scheme(kind, config)
        self.tree: Json = {}
        self.wraps = 0  # total so far

    def start(self, members: Sequence[MemberId]) -> Json:
        outcome = self.scheme.init(members)
        self.tree = _tree(self.scheme)
        return self._panel(None, outcome, [], [])

    def after(self, outcome: RekeyOutcome, batch: Batch) -> Json:
        """The panel for a change that was already applied (by a simulator)."""
        before = _quiet(self.tree)
        self.tree = _tree(self.scheme)
        leaving = [e.member for e in batch.events if e.kind is EventKind.LEAVE]
        joining = [e.member for e in batch.events if e.kind is not EventKind.LEAVE]
        return self._panel(before, outcome, leaving, joining)

    def apply(self, batch: Batch) -> Json:
        return self.after(self.scheme.apply(batch), batch)

    def still(self, waiting: Iterable[Event] = ()) -> Json:
        """A panel for a step in which this group did not rekey. waiting: changes it
        has received but not applied yet."""
        events = list(waiting)
        return {
            "title": self.title,
            "before": None,
            "after": _quiet(self.tree),
            "leaving": [e.member for e in events if e.kind is EventKind.LEAVE],
            "joining": [],
            "waiting": bool(events),
            "wraps": 0,
            "total": self.wraps,
            "cost": "waiting" if events else "",
        }

    def _panel(
        self,
        before: Json | None,
        outcome: RekeyOutcome,
        leaving: list[MemberId],
        joining: list[MemberId],
    ) -> Json:
        cost = outcome.cost
        self.wraps += cost.wraps
        if self.kind == "tgdh":
            text = f"{cost.modexp_serial} sequential exponentiations"
        else:
            text = f"{cost.wraps} wraps"
        return {
            "title": self.title,
            "kind": self.kind,
            "before": before,
            "after": self.tree,
            "leaving": leaving,
            "joining": joining,
            "waiting": False,
            "wraps": cost.wraps,
            # the scheme's own cost unit: wraps, or TGDH's exponentiations on the
            # critical path (it sends no wraps)
            "amount": cost.modexp_serial if self.kind == "tgdh" else cost.wraps,
            "total": self.wraps,
            "cost": text,
        }


# ---- steps ----


def _step(
    label: str, caption: str, panels: Sequence[Json], tone: str = "", **extra: Any
) -> Json:
    """One step of the animation. label: a few words for the step list; caption: one
    or two sentences under the trees; extra: the experiment's picture (bars, counts,
    timeline, grid or message)."""
    return {
        "label": label,
        "caption": caption,
        "panels": list(panels),
        "tone": tone,
        **extra,
    }


def _result(steps: list[Json], caption: str, tone: str = "good") -> Json:
    """The last step: the same picture as the step before, with the conclusion."""
    return {**steps[-1], "label": "Result", "caption": caption, "tone": tone}


def _event_text(event: Event) -> str:
    return f"u{event.member} {event.kind.value}s"


def _events(changes: Sequence[tuple[EventKind, int]], first_seq: int) -> list[Event]:
    """Numbered events, one second apart, starting at time 1."""
    return [
        Event(first_seq + i, kind, MemberId(member), time=float(i + 1))
        for i, (kind, member) in enumerate(changes)
    ]


def _members(n: int) -> list[MemberId]:
    return [MemberId(m) for m in range(1, n + 1)]


def _saved(name: str) -> list[dict[str, Any]] | None:
    """The rows of results/<name>.json, or None if the experiment never ran."""
    try:
        rows = json.loads((RESULTS_DIR / f"{name}.json").read_text())
    except (OSError, ValueError):
        return None
    return rows if isinstance(rows, list) else None


def _bars(labels: list[str], series: list[tuple[str, str, list[int]]]) -> Json:
    """Bars per step: (name, colour class, one value per label)."""
    return {
        "labels": list(labels),
        "series": [{"name": n, "kind": k, "values": list(v)} for n, k, v in series],
    }


# ---- 1: scaling ----

SCALING_CHANGES = (
    (EventKind.LEAVE, 5),
    (EventKind.LEAVE, 12),
    (EventKind.JOIN, 17),
    (EventKind.LEAVE, 3),
    (EventKind.JOIN, 18),
)


PAIRS = {
    "star-lkh": ("star", "lkh"),
    "lkh-tgdh": ("lkh", "tgdh"),
}
UNITS = {"star": "wraps", "lkh": "wraps", "tgdh": "sequential exponentiations"}
TITLES = {"star": "Star", "lkh": "LKH, degree 4", "tgdh": "TGDH"}


def _sponsor(panel: Json) -> str:
    """The TGDH member whose leaf is marked as this change's sponsor."""
    for node in panel["after"]["nodes"]:
        if node["sponsor"] and node["member"] is not None:
            return f"u{node['member']}"
    return "the sponsor"


def _why(kind: str, event: Event, panel: Json) -> str:
    """One sentence on where a scheme's cost for this change comes from."""
    leave = event.kind is EventKind.LEAVE
    if kind == "star":
        if leave:
            return "Star sends the new group key to each remaining member separately."
        return "Star wraps the new key under the old one, plus one for the newcomer."
    if kind == "lkh":
        if leave:
            return "LKH replaces only the keys on the leaver's path."
        return "LKH wraps each new path key under its old version, plus one unicast."
    return (
        f"In TGDH there is no controller: {_sponsor(panel)} (the sponsor) refreshes "
        "its share and recomputes the keys up its path, with Diffie–Hellman "
        "exponentiations at every level."
    )


def _scaling(options: dict[str, str]) -> list[Json]:
    """Two schemes (Star and LKH, or LKH and TGDH) get the same 16 members and the
    same events. Each is charged in its own unit: wraps for Star and LKH, sequential
    exponentiations for TGDH."""
    pair = options.get("pair", "star-lkh")
    if pair not in PAIRS:
        raise ApiError(f"unknown pair {pair!r}")
    kinds = PAIRS[pair]
    members = _members(16)
    groups = [Group(TITLES[k], k, SchemeConfig(seed=SEED)) for k in kinds]
    labels: list[str] = []
    costs: list[list[int]] = [[], []]

    def bars() -> Json:
        return _bars(
            labels,
            [(f"{NAMES[k]} ({UNITS[k]})", k, costs[i]) for i, k in enumerate(kinds)],
        )

    def amounts(panels: list[Json]) -> str:
        return ", ".join(
            f"{NAMES[k]} {p['amount']} {UNITS[k]}"
            for k, p in zip(kinds, panels, strict=True)
        )

    panels = [g.start(members) for g in groups]
    starts = {
        "star": "Star puts the group key under every member's own key.",
        "lkh": "LKH builds a tree of degree 4 and puts every key under each child.",
        "tgdh": (
            "TGDH members build a binary tree of Diffie–Hellman keys together; "
            "nobody holds all the keys."
        ),
    }
    steps = [
        _step(
            "Start: 16 members",
            f"{' '.join(starts[k] for k in kinds)} Cost to set up: {amounts(panels)}.",
            panels,
            bars=bars(),
        )
    ]
    for event in _events(SCALING_CHANGES, len(members)):
        panels = [g.apply(Batch.single(event)) for g in groups]
        labels.append(_event_text(event))
        for i, panel in enumerate(panels):
            costs[i].append(panel["amount"])
        why = " ".join(_why(k, event, p) for k, p in zip(kinds, panels, strict=True))
        steps.append(
            _step(
                _event_text(event),
                f"{_event_text(event)}: {amounts(panels)}. {why}",
                panels,
                bars=bars(),
            )
        )

    totals = ", ".join(
        f"{NAMES[k]} {sum(costs[i])} {UNITS[k]}" for i, k in enumerate(kinds)
    )
    if pair == "star-lkh":
        last = (
            f"For these {len(SCALING_CHANGES)} changes: {totals}. A Star leave grows "
            "with n, an LKH leave with log n."
        )
    else:
        last = (
            f"For these {len(SCALING_CHANGES)} changes: {totals}. Both grow with "
            "log n, but an exponentiation costs far more than an AES wrap: TGDH "
            "pays in computation for not trusting a controller."
        )
    saved = _saved("exp1_scaling")
    if saved:
        big = max(r["n"] for r in saved)
        leave = {
            r["scheme"]: r for r in saved if r["n"] == big and r["kind"] == "leave"
        }
        if all(k in leave for k in kinds):
            field = {"star": "wraps", "lkh": "wraps", "tgdh": "modexp_serial"}
            parts = [f"{NAMES[k]} {leave[k][field[k]]:.0f} {UNITS[k]}" for k in kinds]
            last += (
                f" In the full experiment with {big} members, one leave costs "
                f"{' and '.join(parts)}."
            )
    steps.append(_result(steps, last))
    return steps


# ---- 2: tree degree ----

DEGREE_CHANGES = (
    (EventKind.LEAVE, 4),
    (EventKind.LEAVE, 11),
    (EventKind.JOIN, 17),
    (EventKind.LEAVE, 14),
)


def _degree(options: dict[str, str]) -> list[Json]:
    """The same 16 members and events on LKH trees of degree 2 and 4."""
    members = _members(16)
    groups = {
        d: Group(f"LKH, degree {d}", "lkh", SchemeConfig(seed=SEED, degree=d))
        for d in (2, 4)
    }
    labels: list[str] = []
    costs: dict[int, list[int]] = {2: [], 4: []}

    def bars() -> Json:
        return _bars(
            labels, [("degree 2", "purple", costs[2]), ("degree 4", "lkh", costs[4])]
        )

    panels = [g.start(members) for g in groups.values()]
    heights = {d: g.scheme.height() for d, g in groups.items()}
    steps = [
        _step(
            "Start: 16 members",
            f"The same 16 members on a binary tree (height {heights[2]}) and on a tree "
            f"of degree 4 (height {heights[4]}). Each member holds one key per level.",
            panels,
            bars=bars(),
        )
    ]
    for event in _events(DEGREE_CHANGES, len(members)):
        panels = [g.apply(Batch.single(event)) for g in groups.values()]
        labels.append(_event_text(event))
        costs[2].append(panels[0]["wraps"])
        costs[4].append(panels[1]["wraps"])
        steps.append(
            _step(
                _event_text(event),
                f"{_event_text(event)}: degree 2 sends {panels[0]['wraps']} wraps, "
                f"degree 4 sends {panels[1]['wraps']}. A tall tree has more keys to "
                "replace; a wide one has more children to wrap each key for.",
                panels,
                bars=bars(),
            )
        )
    last = f"Degree 2 sent {sum(costs[2])} wraps, degree 4 sent {sum(costs[4])}."
    saved = _saved("exp2_degree")
    if saved:
        big = max(r["n"] for r in saved)
        rows = [r for r in saved if r["n"] == big and r["kind"] == "leave"]
        best = min(rows, key=lambda r: r["wraps"])
        last += (
            f" In the full experiment ({big} members) a leave is cheapest at degree "
            f"{best['degree']}, close to the d·log_d n − 1 prediction."
        )
    steps.append(_result(steps, last))
    return steps


# ---- 3: batching ----

BATCH_CHANGES = (
    (EventKind.JOIN, 17),
    (EventKind.LEAVE, 3),
    (EventKind.LEAVE, 10),
    (EventKind.JOIN, 18),
    (EventKind.LEAVE, 6),
    (EventKind.JOIN, 19),
    (EventKind.LEAVE, 14),
    (EventKind.LEAVE, 1),
)
WINDOW = 4  # seconds


def _batching(options: dict[str, str]) -> list[Json]:
    """One LKH group rekeys after every event, the other once per window."""
    members = _members(16)
    now = Group("Rekey on every change", "lkh", SchemeConfig(seed=SEED))
    later = Group(f"Rekey every {WINDOW} s", "lkh", SchemeConfig(seed=SEED))
    events = _events(BATCH_CHANGES, len(members))
    rekeys = {"now": 0, "later": 0}
    waiting: list[Event] = []
    exposure: list[float] = []

    def timeline(t: float) -> Json:
        return {
            "length": len(events),
            "window": WINDOW,
            "now": t,
            "events": [
                {"t": e.time, "text": _event_text(e), "kind": e.kind.value}
                for e in events
            ],
        }

    def counts() -> list[Json]:
        return [
            {"label": "rekeys", "a": rekeys["now"], "b": rekeys["later"]},
            {"label": "wraps", "a": now.wraps, "b": later.wraps},
        ]

    now.start(members)
    later.start(members)
    now.wraps = later.wraps = 0  # count only the changes
    steps = [
        _step(
            "Start",
            "Two identical LKH groups of 16. One change arrives per second. The left "
            "group rekeys at once; the right group collects changes and rekeys once "
            f"every {WINDOW} seconds.",
            [now.still(), later.still()],
            timeline=timeline(0),
            counts=counts(),
        )
    ]
    for event in events:
        left = now.apply(Batch.single(event))
        rekeys["now"] += 1
        waiting.append(event)
        if event.time % WINDOW == 0:
            right = later.apply(Batch(tuple(waiting), event.time))
            rekeys["later"] += 1
            exposure += [
                event.time - e.time for e in waiting if e.kind is EventKind.LEAVE
            ]
            caption = (
                f"t = {event.time:.0f} s, {_event_text(event)}. The window closes: the "
                f"right group applies all {len(waiting)} waiting changes in one rekey "
                f"({right['wraps']} wraps)."
            )
            waiting = []
            tone = ""
        else:
            right = later.still(waiting)
            gone = [f"u{e.member}" for e in waiting if e.kind is EventKind.LEAVE]
            caption = (
                f"t = {event.time:.0f} s, {_event_text(event)}. The left group rekeys "
                f"({left['wraps']} wraps); the right group waits."
                + (f" {', '.join(gone)} left but can still read." if gone else "")
            )
            tone = "warn" if gone else ""
        steps.append(
            _step(
                f"t = {event.time:.0f} s  {_event_text(event)}",
                caption,
                [left, right],
                tone,
                timeline=timeline(event.time),
                counts=counts(),
            )
        )
    saving = 1 - later.wraps / now.wraps
    last = (
        f"Batching sent {later.wraps} wraps instead of {now.wraps} ({saving:.0%} "
        f"fewer), in {rekeys['later']} rekeys instead of {rekeys['now']}. The price: "
        f"a leaver kept access for {sum(exposure) / len(exposure):.1f} s on average."
    )
    saved = _saved("exp3_batch")
    if saved:
        big = max(r["n"] for r in saved)
        rows = {
            r["interval"]: r for r in saved if r["n"] == big and r["scheme"] == "lkh"
        }
        if 0 in rows and 10 in rows:
            cut = 1 - rows[10]["wraps_per_event"] / rows[0]["wraps_per_event"]
            last += (
                f" Full experiment, {big} members, 10 s windows: {cut:.0%} fewer wraps."
            )
    steps.append(_result(steps, last))
    return steps


# ---- 4, 5 and 7: who can read which epoch ----


def _scheme_option(options: dict[str, str]) -> str:
    scheme = options.get("scheme", "lkh")
    if scheme not in NAMES:
        raise ApiError(f"unknown scheme {scheme!r}")
    return scheme


def _replay(
    kind: str, config: SchemeConfig, events: Sequence[Event]
) -> tuple[Simulator, list[Json]]:
    """Runs the events one per epoch through a simulator (which seals a probe message
    in every epoch) and returns it with one panel per epoch, epoch 0 first."""
    group = Group(NAMES[kind], kind, config)
    simulator = Simulator(group.scheme)
    simulator.init(common.MEMBERS)
    group.tree = _tree(group.scheme)
    panels = [{**group.still(), "after": group.tree}]
    for event in events:
        batch = Batch.single(event)
        panels.append(group.after(simulator.apply(batch), batch))
    return simulator, panels


def _readable(
    simulator: Simulator, people: Iterable[Sequence[MemberId]], upto: int
) -> list[list[bool]]:
    """For each set of people (pooling their keys): which epochs they can read as of
    epoch `upto`. Like the verifier, but limited to what exists by then: every key
    they had learned by `upto`, closed under the rekey messages sent by `upto`, tried
    on each epoch's probe message. At the last epoch this is exactly the verifier's
    view (every key ever held, the whole transcript)."""
    probes = {d.epoch: d for d in simulator.transcript.data}
    sent = Transcript(
        rekeys=[m for m in simulator.transcript.rekeys if m.epoch <= upto],
        data=list(simulator.transcript.data),
    )
    dh = simulator.scheme.config.dh
    result = []
    for together in people:
        known = [
            h.key
            for m in together
            for h in simulator.scheme.keyring(m).history
            if h.epoch <= upto
        ]
        keys = closure(known, sent, dh)
        result.append([can_read(keys, probes[r.epoch]) for r in simulator.epochs])
    return result


def _cell(member: bool, reads: bool) -> str:
    """in: a member who can read; out: neither; leak: reads without being a member;
    lost: a member who cannot read."""
    if member:
        return "in" if reads else "lost"
    return "leak" if reads else "out"


def _columns(simulator: Simulator) -> list[Json]:
    return [
        {
            "epoch": r.epoch,
            "event": _event_text(r.batch.events[0]) if r.epoch else "start",
        }
        for r in simulator.epochs
    ]


def _grid(
    simulator: Simulator,
    rows: Sequence[tuple[str, Sequence[MemberId]]],
    upto: int,
    before: Json | None = None,
) -> Json:
    """The read grid as of epoch `upto`: epochs 0 to `upto` are filled in. Cells that
    turned red since `before` (the previous step's grid) are listed in "fresh", so the
    page can point at the moment a leak happens."""
    reads = _readable(simulator, [people for _, people in rows], upto)
    cells = [
        [
            _cell(any(m in r.members for m in people), reads[i][e])
            for e, r in enumerate(simulator.epochs)
        ]
        for i, (_, people) in enumerate(rows)
    ]
    fresh = [
        [i, e]
        for i, row in enumerate(cells)
        for e in range(upto + 1)
        if row[e] in ("leak", "lost")
        and (
            before is None
            or e >= before["shown"]
            or before["rows"][i]["cells"][e] != row[e]
        )
    ]
    return {
        "epochs": _columns(simulator),
        "shown": upto + 1,
        "rows": [
            {"label": label, "cells": c}
            for (label, _), c in zip(rows, cells, strict=True)
        ],
        "fresh": fresh,
    }


def _when(
    simulator: Simulator, people: Sequence[MemberId], epoch: int, upto: int
) -> str:
    """How an epoch relates to someone's membership so far (up to `upto`): before
    they joined, after they left, or while they were away."""
    inside = [
        r.epoch
        for r in simulator.epochs[: upto + 1]
        if any(m in r.members for m in people)
    ]
    earlier = any(e < epoch for e in inside)
    later = any(e > epoch for e in inside)
    if earlier and later:
        return "while away"
    if later:
        return "before joining"
    if earlier:
        return "after leaving"
    return "never a member"


def _span(epochs: list[int]) -> str:
    """[0, 1, 2, 5] -> "e0–e2, e5"."""
    parts: list[str] = []
    start = prev = epochs[0]
    for e in [*epochs[1:], None]:
        if e is not None and e == prev + 1:
            prev = e
            continue
        parts.append(f"e{start}" if start == prev else f"e{start}–e{prev}")
        if e is not None:
            start = prev = e
    return ", ".join(parts)


def _leak_text(
    simulator: Simulator,
    rows: Sequence[tuple[str, Sequence[MemberId]]],
    grid: Json,
) -> str:
    """The cells that just turned red, in words, one phrase per person and reason:
    "u10 can now read e0–e5 (before joining)"."""
    upto = grid["shown"] - 1
    groups: dict[tuple[int, str], list[int]] = {}
    for i, e in grid["fresh"]:
        if grid["rows"][i]["cells"][e] == "lost":
            reason = "lost"
        else:
            reason = _when(simulator, rows[i][1], e, upto)
        groups.setdefault((i, reason), []).append(e)
    parts = []
    for (i, reason), epochs in groups.items():
        label = rows[i][0]
        if reason == "lost":
            parts.append(f"{label} cannot read {_span(epochs)} as a member")
        else:
            parts.append(f"{label} can now read {_span(epochs)} ({reason})")
    return "; ".join(parts)


def _what(simulator: Simulator, epoch: int) -> str:
    if epoch == 0:
        return f"start: {len(simulator.epochs[0].members)} members"
    return _event_text(simulator.epochs[epoch].batch.events[0])


def _reuse(simulator: Simulator, people: Sequence[MemberId]) -> list[list[str]]:
    """Per epoch, what the verifier's key-reuse check finds there, in words: a group
    key that repeats an earlier epoch's, or keys that got a new name (version or node)
    but kept bytes the group already used."""
    rings = [simulator.scheme.keyring(m) for m in people]
    found: list[list[str]] = [[] for _ in simulator.epochs]
    count = [0] * len(simulator.epochs)
    for violation in check_key_reuse(rings, simulator.epochs):
        if violation.detail.startswith("same group key as epoch"):
            earlier = violation.detail.rsplit(" ", 1)[-1]
            found[violation.epoch].append(f"the group key is the same as e{earlier}'s")
        else:
            count[violation.epoch] += 1
    for e, n in enumerate(count):
        if n:
            keys = "key" if n == 1 else "keys"
            found[e].append(f"{n} {keys} got a new name but kept old bytes")
    return found


def _fault_option(scheme: str, options: dict[str, str]) -> Fault:
    try:
        fault = Fault(options.get("fault", "none"))
    except ValueError as error:
        raise ApiError(f"unknown fault {options.get('fault')!r}") from error
    if fault not in make_scheme(scheme).supported_faults:
        raise ApiError(f"{NAMES[scheme]} does not support the fault {fault.value}")
    return fault


def _secrecy(options: dict[str, str]) -> list[Json]:
    """Runs the shared scenario; the grid fills in one epoch per step."""
    scheme = _scheme_option(options)
    fault = _fault_option(scheme, options)
    simulator, panels = _replay(
        scheme, SchemeConfig(seed=SEED, fault=fault), common.SCENARIO
    )
    everyone = sorted({m for r in simulator.epochs for m in r.members})
    rows = [(f"u{m}", [m]) for m in everyone]
    reuse = _reuse(simulator, everyone)
    steps = []
    grid: Json | None = None
    for e, panel in enumerate(panels):
        grid = {**_grid(simulator, rows, e, grid), "reuse": [len(r) for r in reuse]}
        what = _what(simulator, e)
        red = any(
            c in ("leak", "lost") for row in grid["rows"] for c in row["cells"][: e + 1]
        )
        if grid["fresh"]:
            caption = f"Epoch {e}, {what}. ✕ {_leak_text(simulator, rows, grid)}."
            tone = "bad"
        elif reuse[e]:
            caption = (
                f"Epoch {e}, {what}. ↺ Nobody reads anything they should not, but "
                f"{' and '.join(reuse[e])}."
            )
            tone = "warn"
        elif red:
            caption = (
                f"Epoch {e}, {what}. No new leak in this step; the red cells from "
                "earlier steps stay red."
            )
            tone = "warn"
        else:
            caption = (
                f"Epoch {e}, {what}. ✓ Each person can read exactly the epochs they "
                "were a member of, using every key they hold so far."
            )
            tone = "good"
        steps.append(_step(f"e{e}  {what}", caption, [panel], tone, grid=grid))
    assert grid is not None
    broken = any(c in ("leak", "lost") for row in grid["rows"] for c in row["cells"])
    if fault is Fault.NONE:
        last = (
            "Former members are locked out of every later epoch and newcomers out of "
            "every earlier one, including u2 and u5 between leaving and rejoining: "
            "forward and backward secrecy hold."
        )
    elif broken:
        last = (
            f"The fault '{fault.value.replace('_', ' ')}' is caught: each red cell "
            "is an epoch someone could read without being a member, or could not read "
            "as one."
        )
    else:
        epochs = ", ".join(f"e{e}" for e, r in enumerate(reuse) if r)
        if fault is Fault.NO_SPONSOR_REFRESH:
            why = (
                "The sponsor kept its old share, so when u9 left, the tree went back "
                "to exactly its e0 state and e2's group key is e0's again. Anyone who "
                "held e0's key could read e2. Here everyone who did is still a member, "
                "so nothing leaks, but if one of them had left in between it would."
            )
        else:
            why = (
                "A rejoiner reused the share it held before leaving. The group key "
                "still changes, because the other shares are new, so nothing leaks; "
                "but an old share that was ever exposed would be valid again."
            )
        last = (
            f"No one reads an epoch they should not, yet the fault is caught: keys "
            f"come back (↺ at {epochs}), which the verifier reports as key reuse. {why}"
        )
    tone = "bad" if broken else ("warn" if any(reuse) else "good")
    steps.append(_result(steps, last, tone))
    return steps


def _collusion(options: dict[str, str]) -> list[Json]:
    """Members leave at different times; then they pool their keys."""
    scheme = _scheme_option(options)
    simulator, panels = _replay(scheme, SchemeConfig(seed=SEED), COLLUSION_SCENARIO)
    left = sorted({e.member for e in COLLUSION_SCENARIO if e.kind is EventKind.LEAVE})
    rows = [(f"u{m}", [m]) for m in left]
    rows.append(("all of them together", left))
    steps = []
    grid: Json | None = None
    for e, panel in enumerate(panels):
        grid = _grid(simulator, rows, e, grid)
        members = simulator.epochs[e].members
        was_in = {m for r in simulator.epochs[:e] for m in r.members}
        former = [f"u{m}" for m in left if m in was_in and m not in members]
        if grid["fresh"]:
            note = f"✕ {_leak_text(simulator, rows, grid)}."
            tone = "bad"
        elif former:
            note = (
                f"Former members right now: {', '.join(former)}. Even pooling every "
                "key they hold, they cannot read this epoch: its cells stay grey."
            )
            tone = "good"
        else:
            note = "No one has left yet."
            tone = ""
        steps.append(
            _step(
                f"e{e}  {_what(simulator, e)}",
                f"Epoch {e}, {_what(simulator, e)}. {note}",
                [panel],
                tone,
                grid=grid,
            )
        )
    won = tried = 0
    for size in range(2, len(left) + 1):
        for coalition in combinations(left, size):
            reads = _readable(simulator, [coalition], len(simulator.epochs) - 1)[0]
            tried += 1
            won += any(
                reads[r.epoch] and not any(m in r.members for m in coalition)
                for r in simulator.epochs
            )
    steps.append(
        _result(
            steps,
            f"Even pooling all their keys, the former members read only epochs one of "
            f"them belonged to. Over every group of former members: {won} of {tried} "
            "could read an epoch they all missed.",
            "bad" if won else "good",
        )
    )
    return steps


def _leaked(options: dict[str, str]) -> list[Json]:
    """Runs the shared scenario, with the chosen fault, then leaks each epoch's group
    key in turn."""
    scheme = _scheme_option(options)
    fault = _fault_option(scheme, options)
    simulator, panels = _replay(
        scheme, SchemeConfig(seed=SEED, fault=fault), common.SCENARIO
    )
    n = len(simulator.epochs)
    dh = simulator.scheme.config.dh
    keys = [r.group_key for r in simulator.epochs]
    opened = [
        set(
            leaked_key(
                simulator.transcript, simulator.epochs, Epoch(k), dh
            ).epochs_broken
        )
        for k in range(n)
    ]

    def grid(rows: int) -> Json:
        return {
            "epochs": _columns(simulator),
            "shown": n,
            "rows": [
                {
                    "label": f"key of e{k}",
                    "cells": [
                        "in" if e == k else ("leak" if e in opened[k] else "out")
                        for e in range(n)
                    ],
                }
                for k in range(rows)
            ],
            "legend": "key",
        }

    def names(epochs: Iterable[int]) -> str:
        return ", ".join(f"e{e}" for e in sorted(epochs))

    if fault is Fault.WRAP_UNDER_DEPARTED:
        wrapped = " Every new key, after a leave too, was wrapped under the old one."
    else:
        wrapped = " Each join after it sent the new key wrapped under the old one."

    steps = [
        _step(
            "The group runs",
            f"The group goes through {n - 1} membership changes. Then, one at a time, "
            "an outsider is given one epoch's group key and the whole transcript.",
            [panels[-1]],
            grid=grid(0),
        )
    ]
    for k in range(n):
        what = _what(simulator, k)
        if opened[k]:
            # the same bytes as the leaked key, or a key reached through wraps
            same = {e for e in opened[k] if keys[e] == keys[k]}
            caption = (
                f"Key of epoch {k} ({what}) leaked: it also opens {names(opened[k])}"
            )
            if same == opened[k]:
                caption += ", which had the very same group key."
            elif same:
                caption += f". Of these, {names(same)} had the very same group key."
            else:
                caption += "."
            if opened[k] - same:
                caption += wrapped
            tone = "bad"
        else:
            caption = f"Key of epoch {k} ({what}) leaked: it opens no other epoch."
            tone = "good"
        steps.append(_step(f"leak e{k}", caption, [panels[k]], tone, grid=grid(k + 1)))

    total = sum(len(o) for o in opened)
    repeats = [(k, e) for k in range(n) for e in range(k + 1, n) if keys[k] == keys[e]]
    if scheme == "tgdh" and fault is Fault.NO_SPONSOR_REFRESH:
        pairs = "; ".join(f"e{k} and e{e}" for k, e in repeats)
        last = (
            f"{total} other epochs opened. The sponsor kept its old share, so when u9 "
            f"left, the tree went back to exactly its e0 state. These epochs share one "
            f"group key: {pairs}, so leaking one opens the other. Correct TGDH draws "
            "a new share every time, and a leaked key opens nothing else."
        )
    elif scheme == "tgdh" and fault is Fault.STALE_KEY_REUSE:
        last = (
            "A rejoiner reused its old share, but the other shares are new, so every "
            "epoch still has its own group key: a leaked key opens no other epoch. "
            "Experiment 4 shows how the verifier catches this fault."
        )
    elif scheme == "tgdh":
        last = "In TGDH a leaked group key never opens another epoch."
    elif fault is Fault.STALE_KEY_REUSE:
        last = (
            f"{total} other epochs opened. Every new key kept the old bytes, so one "
            "leaked key is the key of every epoch."
        )
    elif fault is Fault.WRAP_UNDER_DEPARTED:
        last = (
            f"{total} other epochs opened. Every new key was wrapped under the old "
            "one, after a leave too, so a leaked key reads every later epoch."
        )
    else:
        last = (
            f"{total} other epochs opened. Star and LKH trade key independence for "
            "cheap joins: a join wraps the new key under the old one, so a leaked key "
            "reads forward until the next leave cuts it off."
        )
        if fault is Fault.SKIP_ANCESTOR:
            last += (
                " Skipping an ancestor lets a leaver follow the path to the new root, "
                "but an outsider who holds only the group key gains nothing more."
            )
    steps.append(_result(steps, last, "bad" if total else "good"))
    return steps


# ---- 6: forgery ----


def _forgery(options: dict[str, str]) -> list[Json]:
    """u1 forges rekey messages to u2 while u9 joins, with signatures and without."""
    scheme = _scheme_option(options)
    members = list(common.MEMBERS)
    roles = {"1": "attacker", "2": "victim"}
    start = Group(NAMES[scheme], scheme, SchemeConfig(seed=SEED))
    steps = [
        _step(
            "Start: 8 members",
            "u1 is a member, so it holds the group key. While u9 joins, u1 sends u2 a "
            "fake rekey message carrying a group key that u1 chose.",
            [{**start.start(members), "roles": roles}],
            message={"from": "u1", "to": "u2", "signed": None, "accepted": None},
        )
    ]
    totals: dict[bool, tuple[int, int]] = {}
    for sign in (True, False):
        group = Group(NAMES[scheme], scheme, SchemeConfig(seed=SEED, sign=sign))
        group.start(members)
        game = forged_rekey(group.scheme, MemberId(1), MemberId(2))
        group.tree = _tree(group.scheme)
        won = played = 0
        for attacker, victim in permutations(members, 2):
            other = make_scheme(scheme, SchemeConfig(seed=SEED, sign=sign))
            other.init(members)
            try:
                result = forged_rekey(other, attacker, victim)
            except ValueError:
                continue
            played += 1
            won += result.adversary_won
        totals[sign] = (won, played)
        how = "signed by the controller" if sign else "with signatures turned off"
        if scheme == "tgdh":
            how = "signed by the sponsor" if sign else "with signatures turned off"
        verdict = "accepts the fake key" if game.adversary_won else "rejects it"
        steps.append(
            _step(
                "Signatures on" if sign else "Signatures off",
                f"Rekey messages {how}: u2 {verdict}. Over every attacker and victim "
                f"pair: {won} of {played} forgeries accepted.",
                [{**group.still(), "roles": roles}],
                "bad" if game.adversary_won else "good",
                message={
                    "from": "u1",
                    "to": "u2",
                    "signed": sign,
                    "accepted": game.adversary_won,
                },
            )
        )
    steps.append(
        _result(
            steps,
            f"With signatures {totals[True][0]} of {totals[True][1]} forgeries get "
            f"through; without, {totals[False][0]} of {totals[False][1]}. Encryption "
            "alone cannot stop an insider, because every member holds the group key.",
        )
    )
    return steps


# ---- the list the page shows ----

FAULTS = {
    name: [f.value for f in Fault if f in make_scheme(name).supported_faults]
    for name in NAMES
}

EXPERIMENTS: list[dict[str, Any]] = [
    {
        "id": 1,
        "title": "Scaling",
        "setup": (
            "16 members. Two schemes side by side (pick Star vs LKH or LKH vs "
            "TGDH), then the same 5 joins and leaves on both."
        ),
        "question": "What does a membership change cost in each scheme?",
        "watch": "Orange keys are replaced. Each arrow is one wrap; TGDH sends none.",
        "run": _scaling,
        "options": ["pair"],
    },
    {
        "id": 2,
        "title": "Tree degree",
        "setup": (
            "16 members on a binary LKH tree and on a degree-4 tree, then the same "
            "4 changes on both."
        ),
        "question": "Is a tall binary tree or a wide tree cheaper for LKH?",
        "watch": "Tall: more keys to replace. Wide: more arrows per key.",
        "run": _degree,
        "options": [],
    },
    {
        "id": 3,
        "title": "Batching",
        "setup": (
            "Two LKH groups of 16. 8 changes arrive one per second; one group "
            "rekeys at once, the other every 4 s."
        ),
        "question": "What does rekeying once per time window save, and cost?",
        "watch": "The right group changes only when a window closes.",
        "run": _batching,
        "options": [],
    },
    {
        "id": 4,
        "title": "Secrecy",
        "setup": (
            "8 members, then 8 changes including two rejoins. After each one, every"
            " person who was ever a member tries to read the epoch with every key "
            "they ever held."
        ),
        "question": "Can former members read later epochs, or newcomers earlier ones?",
        "watch": "A cell turns red the moment someone gets a key they should not have.",
        "run": _secrecy,
        "options": ["scheme", "fault"],
    },
    {
        "id": 5,
        "title": "Collusion",
        "setup": (
            "8 members; five of them leave at different times, two rejoin. Then "
            "they pool their keys."
        ),
        "question": "Can former members pool their keys to read what they all missed?",
        "watch": "The last row pools every former member's keys.",
        "run": _collusion,
        "options": ["scheme"],
    },
    {
        "id": 6,
        "title": "Forgery",
        "setup": (
            "8 members. u1 tries to make u2 accept a group key u1 chose, with and "
            "without signatures."
        ),
        "question": "Can a member make another member accept a fake group key?",
        "watch": "The same forged message, with and without signatures.",
        "run": _forgery,
        "options": ["scheme"],
    },
    {
        "id": 7,
        "title": "Leaked key",
        "setup": (
            "8 members and 8 changes, then each epoch's group key is leaked in turn."
        ),
        "question": "If one epoch's group key leaks, which other epochs does it open?",
        "watch": "Each row leaks one key. Red: another epoch it opens.",
        "run": _leaked,
        "options": ["scheme", "fault"],
    },
]


def listing() -> Json:
    """What the page needs before running anything."""
    return {
        "experiments": [
            {k: v for k, v in e.items() if k != "run"} for e in EXPERIMENTS
        ],
        "schemes": [{"id": k, "name": v} for k, v in NAMES.items()],
        "pairs": [
            {"id": k, "name": " vs ".join(NAMES[s] for s in v)}
            for k, v in PAIRS.items()
        ],
        "faults": FAULTS,
    }


def run(query: dict[str, str]) -> Json:
    """Runs one live experiment and returns its steps."""
    try:
        number = int(query.get("id", ""))
    except ValueError as error:
        raise ApiError("id must be a number from 1 to 7") from error
    experiment = next((e for e in EXPERIMENTS if e["id"] == number), None)
    if experiment is None:
        raise ApiError("id must be a number from 1 to 7")
    return {"id": number, "steps": experiment["run"](query)}
