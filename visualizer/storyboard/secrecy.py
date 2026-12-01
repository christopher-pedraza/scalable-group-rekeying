"""Experiment 4: forward and backward secrecy of correct runs, and every injected fault
next to the correct run of the same events."""

import re
from collections.abc import Sequence

from experiments import exp4_secrecy

from scalable_group_rekeying.crypto import fingerprint
from scalable_group_rekeying.types import Epoch, EventKind, Fault
from scalable_group_rekeying.verifier import closure
from visualizer.storyboard import attack
from visualizer.storyboard.attack import NAMES, Change, Row, Run
from visualizer.storyboard.scene import (
    ADVERSARY,
    NEW,
    Scene,
    by_id,
    card,
    count,
    leaf_of,
    nid,
    path_up,
    verdict,
)

JOIN, LEAVE, REJOIN = EventKind.JOIN, EventKind.LEAVE, EventKind.REJOIN
RIGHT = 1370
PANEL = (1390, 390, 515)


def _matrix(run: Run, member: int) -> str:
    keys = run.keys_of(member)
    can = [str(r.epoch) for r in run.simulator.epochs if run.reads(keys, r.epoch)]
    cannot = [str(r.epoch) for r in run.simulator.epochs if str(r.epoch) not in can]
    return f"reads epoch {', '.join(can)} · cannot read {', '.join(cannot)}"


def _summary(run: Run, member: int, epoch: int) -> Row:
    """One line for a whole epoch's rekey traffic, as member sees it."""
    keys = run.keys_of(member)
    messages = run.traces[epoch].outcome.messages
    if run.name == "tgdh":
        what = count(len(messages), "broadcast")
    else:
        wraps = [
            run.opens(keys, Epoch(epoch), i, j)
            for i, m in enumerate(messages)
            for j in range(len(m.wraps))
        ]
        what = f"{sum(wraps)} of {len(wraps)} wraps open"
    read = run.reads(keys, epoch)
    return (
        f"epoch {epoch}: {what}; message {'DECRYPTED' if read else 'unreadable'}",
        "breach" if read else "blocked",
    )


def correct_scene(name: str) -> Scene:
    run = Run(name, 8)
    leave = run.apply(LEAVE, 3)
    join = run.apply(JOIN, 9)
    scene = Scene(
        f"exp4-{name}-secrecy",
        "Exp 4 · secrecy verification",
        f"{NAMES[name]} — Forward and backward secrecy",
        "Experiment 4, fault = none · the verifier's closure over every key held and "
        "all public traffic",
    )
    attack.begin(scene, run, 0, RIGHT)
    s = scene.step(
        "Question 1: can a member who left read later traffic? (forward secrecy). u3 "
        "will keep every key and record every message."
    )
    leaf = leaf_of(run.traces[0].after, 3)
    s.node(nid(leaf.id), state=ADVERSARY, tag="WILL LEAVE")
    s.hud(badge="DEFENDED · fault = none", tone="good")

    attack.rekey(scene, run, leave, (LEAVE, 3), RIGHT, spot=(1650, 295))

    keys = run.keys_of(3)
    s = scene.step(
        "u3 attacks epoch 1 with everything it can compute from all its keys and the "
        "whole transcript."
    )
    attack.calm(s)
    s.packet(
        [nid(leave.after.root), "gone3"],
        ["epoch 1 traffic"],
        "replay",
        dock=(-250, 30),
        result="bad",
    )
    rows = attack.attempt_rows(run, keys, 1, "u3")
    if name != "tgdh":
        assert not run.reads(keys, 1)
        rows.append(("epoch 1 message: cannot decrypt", "blocked"))
    attack.log(s, "log", *PANEL, "u3 tries epoch 1", rows)

    s = scene.step(
        "Question 2: can a newcomer read what was sent before it joined? (backward "
        "secrecy). u9 now joins."
    )
    s.delpanel("log")
    first, second = attack.rekey(
        scene, run, join, (JOIN, 9), RIGHT, keep=["gone3"], intro=s.caption
    )
    scene.steps.remove(s)
    first.delpanel("log", 0)
    first.node("gone3", 0, state=ADVERSARY)

    s = scene.step(
        "u9 replays the recorded rekey traffic of epochs 0 and 1 against all the keys "
        "it now holds."
    )
    attack.calm(s)
    new_leaf = nid(leaf_of(join.after, 9).id)
    s.node(new_leaf, state=ADVERSARY, tag="SNOOPING")
    s.packet(
        [nid(join.after.root), new_leaf],
        ["recorded epochs 0, 1"],
        "replay",
        result="bad",
        dock=(0, -95),
    )
    attack.log(
        s,
        "log",
        *PANEL,
        "u9 tries the past",
        [_summary(run, 9, 0), _summary(run, 9, 1)],
        every=800,
        at=1900,
    )

    full = exp4_secrecy._violations(name, Fault.NONE)
    keys3, keys9 = run.keys_of(3), run.keys_of(9)
    held = [run.reads(keys3, e) for e in range(3)]
    new = [run.reads(keys9, e) for e in range(3)]
    assert held == [True, False, False] and new == [False, False, True]
    assert not run.verifier.violations and not full
    s = scene.step(
        "Each person reads exactly the epochs in which they were a member: both "
        "secrecy properties hold."
    )
    s.delpanel("log")
    verdict(
        s,
        "Verdict: both attacks blocked",
        [
            (f"u3, left at epoch 1: {_matrix(run, 3)}", "ok"),
            (f"u9, joined at epoch 2: {_matrix(run, 9)}", "ok"),
            ("This run: 0 verifier violations", "ok"),
            (
                "Full 8-event experiment scenario (joins, leaves, rejoins): "
                f"{len(full)} violations",
                "ok",
            ),
        ],
        tone="good",
    )
    return scene


# ---------- faults ----------


def _readable_detail(text: str) -> str:
    return re.sub(r"KeyRef\(node=(\d+), version=(\d+)\)", r"k\1.\2", text)


def _finding_rows(run: Run) -> list[Row]:
    """The verifier's findings, one line for each kind of check."""
    found = sorted(
        run.verifier.violations,
        key=lambda v: (v.check, v.epoch, v.member or 0, v.detail),
    )
    rows: list[Row] = []
    for check in sorted({v.check for v in found}):
        of_kind = [v for v in found if v.check is check]
        v = of_kind[0]
        who = f" u{v.member}" if v.member else ""
        more = f" (+{len(of_kind) - 1} more)" if len(of_kind) > 1 else ""
        rows.append(
            (
                f"Verifier {check.value.upper()}, epoch {v.epoch}:{who} "
                f"{_readable_detail(v.detail)}{more}",
                "bad",
            )
        )
    return rows


FAULT_TITLES = {
    Fault.STALE_KEY_REUSE: "Stale key reuse",
    Fault.WRAP_UNDER_DEPARTED: "Wrap under a departed member's key",
    Fault.SKIP_ANCESTOR: "Skipped ancestor",
    Fault.NO_SPONSOR_REFRESH: "No sponsor refresh",
}


def _fault_text(name: str, fault: Fault) -> str:
    match fault:
        case Fault.STALE_KEY_REUSE:
            return (
                "Injected fault: every changed key gets a new version number but keeps "
                "its old bytes. Watch the fingerprints."
                if name != "tgdh"
                else "Injected fault: a rejoining member reuses the last secret "
                "share it held. Watch its fingerprint."
            )
        case Fault.WRAP_UNDER_DEPARTED:
            return (
                "Injected fault: after a leave, a new key is still wrapped under the "
                "node's own OLD key, which the leaver holds."
            )
        case Fault.SKIP_ANCESTOR:
            return (
                "Injected fault: the lowest node above the leaver keeps its key, and "
                "its parent is still wrapped under it."
            )
        case _:
            return (
                "Injected fault: the sponsor keeps its old secret share. Version "
                "numbers still change, so members accept the update."
            )


def controller_fault_scene(name: str, fault: Fault) -> Scene:
    changes: list[Change] = [(LEAVE, 3)]
    if fault is Fault.STALE_KEY_REUSE:
        changes.append((JOIN, 9))
    scene = Scene(
        f"exp4-{name}-{fault.value.replace('_', '-')}",
        "Exp 4 · injected faults",
        f"{NAMES[name]} — {FAULT_TITLES[fault]}",
        f"Experiment 4 · correct run first, then fault = {fault.value}, same events "
        "and seed",
    )
    good = Run(name, 8)
    bad = Run(name, 8, fault)
    for kind, m in changes:
        good.apply(kind, m)
        bad.apply(kind, m)

    attack.begin(scene, good, 0, RIGHT)
    for part, run in (("good", good), ("bad", bad)):
        leave = run.traces[1]
        if part == "good":
            s = scene.step(
                "Part A, the correct protocol. u3 is about to leave and will try to "
                "keep reading."
            )
            s.hud(badge="DEFENDED · fault = none", tone="good")
        else:
            s = scene.step("Part B. " + _fault_text(name, fault))
            attack.reset(s, run, 0, RIGHT)
            s.hud(badge=f"VULNERABLE · fault = {fault.value}", tone="bad")
        s.node(
            nid(leaf_of(run.traces[0].after, 3).id),
            at=500,
            state=ADVERSARY,
            tag="WILL LEAVE",
        )

        first, second = attack.rekey(
            scene,
            run,
            leave,
            (LEAVE, 3),
            RIGHT,
            spot=(1650, 295),
            intro=_leave_note(run, part, fault),
        )

        keys = run.keys_of(3)
        reads = run.reads(keys, 1)
        assert reads == (part == "bad"), (name, fault, part)
        s = scene.step(
            "u3 tries epoch 1 with every key it holds: it gets in."
            if reads
            else "u3 tries epoch 1 with every key it holds: nothing opens."
        )
        attack.calm(s)
        s.packet(
            [nid(leave.after.root), "gone3"],
            ["epoch 1 traffic"],
            "replay",
            dock=(-250, 30),
            result="ok" if reads else "bad",
        )
        rows = attack.attempt_rows(run, keys, 1, "u3")
        if fault is Fault.STALE_KEY_REUSE:
            before = run.simulator.epochs[0].group_key
            after = run.simulator.epochs[1].group_key
            same = before == after
            opened = sum(mark == "breach" and "{" in text for text, mark in rows)
            wraps = sum("{" in text for text, _ in rows)
            rows = [
                (f"old TEK fingerprint {fingerprint(before)}", None),
                (
                    f"new TEK fingerprint {fingerprint(after)}"
                    + (" — IDENTICAL" if same else " — different"),
                    "breach" if same else "blocked",
                ),
                (
                    f"{opened} of {wraps} wraps open with its keys",
                    "breach" if opened else "blocked",
                ),
            ]
        rows.append(
            (
                f"epoch 1 message: {'DECRYPTED' if reads else 'cannot decrypt'}",
                "breach" if reads else "blocked",
            )
        )
        if fault is Fault.SKIP_ANCESTOR and part == "bad":
            assert leave.before is not None
            old, new = by_id(leave.before), by_id(leave.after)
            for n in path_up(old, leaf_of(leave.before, 3).id)[1:]:
                if new[n].version == old[n].version:
                    s.node(nid(n), at=100, state="invalid", tag="NOT REKEYED")
        attack.log(
            s, "log", *PANEL, f"u3 ({'vulnerable' if reads else 'blocked'})", rows
        )

        if len(changes) > 1:
            join = run.traces[2]
            first, second = attack.rekey(
                scene,
                run,
                join,
                (JOIN, 9),
                RIGHT,
                keep=["gone3"],
                intro="u9 joins. It should learn nothing about earlier epochs.",
            )
            first.delpanel("log", 0)
            keys9 = run.keys_of(9)
            past = run.reads(keys9, 0)
            s = scene.step(
                "u9 holds the same TEK bytes as epoch 0: it reads the past."
                if past
                else "u9 cannot open anything sent before it joined."
            )
            attack.calm(s)
            leaf = nid(leaf_of(join.after, 9).id)
            s.node(leaf, state=ADVERSARY, tag="SNOOPING")
            s.packet(
                [nid(join.after.root), leaf],
                ["recorded epoch 0"],
                "replay",
                dock=(0, -95),
                result="ok" if past else "bad",
            )
            attack.log(
                s, "log", *PANEL, "u9 tries the past", [_summary(run, 9, 0)], at=1900
            )

    full = exp4_secrecy._violations(name, fault)
    checks = sorted({v.check.value.upper() for v in full})
    s = scene.step(
        "The verifier accepts the correct run and reports the injected fault: the "
        "check is able to fail."
    )
    s.delpanel("log")
    assert not good.verifier.violations and bad.verifier.violations
    verdict(
        s,
        "Defended vs vulnerable",
        [
            ("fault = none: u3 cannot read after leaving · 0 violations", "ok"),
            (f"fault = {fault.value}: u3 reads epoch 1", "bad"),
            *_finding_rows(bad),
            (
                f"Full 8-event experiment: {len(full)} violations "
                f"({', '.join(checks)})",
                None,
            ),
        ],
        tone="bad",
    )
    return scene


def _leave_note(run: Run, part: str, fault: Fault) -> str:
    if part == "good":
        return (
            "u3 leaves. The controller replaces every shared key u3 held, and wraps "
            "nothing new under a key u3 knows."
        )
    trace = run.traces[1]
    assert trace.before is not None
    old, new = by_id(trace.before), by_id(trace.after)
    path = path_up(old, leaf_of(trace.before, 3).id)[1:]
    if fault is Fault.SKIP_ANCESTOR:
        (kept,) = (n for n in path if new[n].version == old[n].version)
        return (
            f"u3 leaves, but node k{kept}.{new[kept].version} keeps its old key. u3 "
            "still holds it."
        )
    if fault is Fault.STALE_KEY_REUSE:
        assert all(new[n].key_fp == old[n].key_fp for n in path)
        return (
            "u3 leaves. Versions go up, but the fingerprints on its path do not "
            "change: the bytes are the same."
        )
    return "u3 leaves. The tree looks correctly rekeyed: the flaw is in the messages."


def tgdh_stale_scene() -> Scene:
    fault = Fault.STALE_KEY_REUSE
    good, bad = Run("tgdh", 4), Run("tgdh", 4, fault)
    for run in (good, bad):
        run.apply(LEAVE, 4)
        run.apply(REJOIN, 4)
    scene = Scene(
        "exp4-tgdh-stale-key-reuse",
        "Exp 4 · injected faults",
        "TGDH — Stale key reuse on rejoin",
        "Experiment 4 · correct run first, then fault = stale_key_reuse, 4 members",
    )
    attack.begin(scene, good, 0, RIGHT)
    for part, run in (("good", good), ("bad", bad)):
        original = leaf_of(run.traces[0].after, 4)
        if part == "good":
            s = scene.step(
                "Part A, the correct protocol. u4 leaves, then rejoins. Note the "
                f"fingerprint of its share: {original.key_fp}."
            )
            s.hud(badge="DEFENDED · fault = none", tone="good")
        else:
            s = scene.step("Part B. " + _fault_text("tgdh", fault))
            attack.reset(s, run, 0, RIGHT)
            s.delpanel("log", 0)
            s.hud(badge=f"VULNERABLE · fault = {fault.value}", tone="bad")
        s.node(nid(original.id), at=500, tag=f"SHARE {original.key_fp}")
        attack.rekey(scene, run, run.traces[1], (LEAVE, 4), RIGHT, spot=(1650, 295))
        first, _ = attack.rekey(
            scene,
            run,
            run.traces[2],
            (REJOIN, 4),
            RIGHT,
            intro="u4 rejoins with a new leaf. Which secret share does it get?",
        )
        first.delete("gone4", 0)
        back = leaf_of(run.traces[2].after, 4)
        same = back.key_fp == original.key_fp
        assert same == (part == "bad")
        s = scene.step(
            "The old share is back: same fingerprint under a new key name."
            if same
            else "u4 has a brand-new share: nothing from its earlier stay is reused."
        )
        attack.calm(s)
        s.node(
            nid(back.id),
            state="invalid" if same else NEW,
            tag="REUSED" if same else "FRESH",
        )
        card(
            s,
            "log",
            *PANEL,
            "u4's secret share",
            [
                (f"before leaving: {original.key_fp}", None),
                (f"after rejoin: {back.key_fp}", "bad" if same else "ok"),
            ],
        )
    full = exp4_secrecy._violations("tgdh", fault)
    assert not good.verifier.violations
    assert {v.check.value for v in bad.verifier.violations} == {"key_reuse"}
    s = scene.step(
        "The sponsor still refreshed its share, so nobody reads anything extra. The "
        "verifier still reports the reuse."
    )
    s.delpanel("log")
    verdict(
        s,
        "Defended vs vulnerable",
        [
            ("fault = none: new share on rejoin · 0 violations", "ok"),
            *_finding_rows(bad),
            ("Secrecy violations: none, thanks to the fresh sponsor share", "ok"),
            (
                f"Full 8-event experiment: {count(len(full), 'violation')}, "
                "one per rejoin",
                None,
            ),
        ],
        tone="bad",
    )
    return scene


def tgdh_sponsor_scene() -> Scene:
    fault = Fault.NO_SPONSOR_REFRESH
    good, bad = Run("tgdh", 4), Run("tgdh", 4, fault)
    for run in (good, bad):
        run.apply(JOIN, 5)
        run.apply(LEAVE, 5)
    scene = Scene(
        "exp4-tgdh-no-sponsor-refresh",
        "Exp 4 · injected faults",
        "TGDH — Sponsor skips its share refresh",
        "Experiment 4 · correct run first, then fault = no_sponsor_refresh, 4 members",
    )
    attack.begin(scene, good, 0, RIGHT)
    for part, run in (("good", good), ("bad", bad)):
        fps = [fingerprint(r.group_key) for r in run.simulator.epochs]
        if part == "good":
            s = scene.step(
                "Part A, the correct protocol: u5 joins, then leaves. The tree returns "
                "to its first shape. Does the first key return too?"
            )
            s.hud(badge="DEFENDED · fault = none", tone="good")
        else:
            s = scene.step("Part B. " + _fault_text("tgdh", fault))
            attack.reset(s, run, 0, RIGHT)
            s.delpanel("log", 0)
            s.hud(badge=f"VULNERABLE · fault = {fault.value}", tone="bad")
        card(
            s,
            "keys",
            1390,
            190,
            515,
            "Group key per epoch",
            [(f"epoch 0: {fps[0]}", None)],
            at=700,
        )
        intros = ["", ""]
        if part == "bad":
            intros = [
                'u5 joins. The faulty sponsor draws no new share: some "new" keys '
                "have bytes seen before.",
                "u5 leaves. Again no new share, so every secret of the first tree "
                "comes back.",
            ]
        first, second = attack.rekey(
            scene, run, run.traces[1], (JOIN, 5), RIGHT, intro=intros[0]
        )
        card(
            second,
            "keys",
            1390,
            190,
            515,
            "Group key per epoch",
            [(f"epoch 0: {fps[0]}", None), (f"epoch 1: {fps[1]}", None)],
            at=2600,
        )
        first, second = attack.rekey(
            scene,
            run,
            run.traces[2],
            (LEAVE, 5),
            RIGHT,
            spot=(1650, 520),
            intro=intros[1],
        )
        same = fps[2] == fps[0]
        assert same == (part == "bad")
        card(
            second,
            "keys",
            1390,
            190,
            515,
            "Group key per epoch",
            [
                (f"epoch 0: {fps[0]}", None),
                (f"epoch 1: {fps[1]}", None),
                (
                    f"epoch 2: {fps[2]}" + (" = epoch 0!" if same else " new"),
                    "bad" if same else "ok",
                ),
            ],
            at=2600,
        )
        leaked = run.simulator.epochs[0].group_key
        keys = closure([leaked], run.simulator.transcript, run.scheme.config.dh)
        reads = run.reads(keys, 2)
        assert reads == same
        s = scene.step(
            "An outsider who learned the epoch 0 key "
            + ("now reads epoch 2 with it." if reads else "gets nothing in epoch 2.")
        )
        attack.calm(s)
        s.delete("gone5")
        s.node(
            "eve",
            kind="member",
            title="Outsider",
            lines=["has epoch 0 key"],
            fp=fps[0],
            x=1650,
            y=760,
            w=260,
            state=ADVERSARY,
            tag="ADVERSARY",
        )
        s.packet(
            [nid(run.traces[2].after.root), "eve"],
            ["epoch 2 message"],
            "replay",
            at=900,
            result="ok" if reads else "bad",
            dock=(0, -105),
        )
    full = exp4_secrecy._violations("tgdh", fault)
    assert not good.verifier.violations and bad.verifier.violations
    s = scene.step(
        "Without a fresh sponsor share, a join followed by a leave brings an old group "
        "key back."
    )
    s.delpanel("keys")
    verdict(
        s,
        "Defended vs vulnerable",
        [
            ("fault = none: three different keys · 0 violations", "ok"),
            ("fault = no_sponsor_refresh: epoch 2 key = epoch 0 key", "bad"),
            *_finding_rows(bad),
            (
                f"Full 8-event experiment: {count(len(full), 'violation')} (key reuse)",
                None,
            ),
        ],
        tone="bad",
    )
    return scene


def scenes() -> list[Scene]:
    found: Sequence[Scene] = [
        correct_scene("star"),
        correct_scene("lkh"),
        correct_scene("tgdh"),
        controller_fault_scene("star", Fault.STALE_KEY_REUSE),
        controller_fault_scene("star", Fault.WRAP_UNDER_DEPARTED),
        controller_fault_scene("lkh", Fault.STALE_KEY_REUSE),
        controller_fault_scene("lkh", Fault.WRAP_UNDER_DEPARTED),
        controller_fault_scene("lkh", Fault.SKIP_ANCESTOR),
        tgdh_stale_scene(),
        tgdh_sponsor_scene(),
    ]
    return list(found)
