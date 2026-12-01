"""Experiment 5: former members pool every key they ever held."""

from itertools import combinations

from experiments import common, exp5_collusion

from scalable_group_rekeying.games import collusion
from scalable_group_rekeying.types import EventKind, MemberId, SchemeConfig
from visualizer.storyboard import attack
from visualizer.storyboard.attack import NAMES, Row, Run
from visualizer.storyboard.scene import (
    ADVERSARY,
    Scene,
    key,
    leaf_of,
    nid,
    users,
    verdict,
)

RIGHT = 1370
PANEL = (1390, 500, 515)
PAIR = (2, 7)
SPOTS = {2: (1520, 295), 7: (1775, 295)}


def _full_experiment(name: str) -> tuple[int, int, int, list[MemberId]]:
    """Experiment 5 as the repo runs it: coalitions, how many broke an epoch, how
    many opened all their own, and who the former members are."""
    simulator, _ = common.simulate(
        SchemeConfig(seed=common.SEED),
        scheme=name,
        events=exp5_collusion.SCENARIO,
        secrecy_every_event=False,
    )
    former = sorted(
        {e.member for e in exp5_collusion.SCENARIO if e.kind is EventKind.LEAVE}
    )
    coalitions = [
        c for size in range(2, len(former) + 1) for c in combinations(former, size)
    ]
    won = passed = 0
    for coalition in coalitions:
        rings = [simulator.scheme.keyring(m) for m in coalition]
        won += collusion(
            rings, simulator.transcript, simulator.epochs, simulator.scheme.config.dh
        ).adversary_won
        own, opened = exp5_collusion._own_epochs(simulator, rings)
        passed += own == opened
    return len(coalitions), won, passed, former


def _ring_row(run: Run, member: int) -> Row:
    refs = [a.ref for a in run.scheme.keyring(MemberId(member)).history]
    names = list(dict.fromkeys(key(r) for r in sorted(refs)))
    return (f"u{member}: {', '.join(names)}", None)


def collusion_scene(name: str) -> Scene:
    # the first three events of the experiment's own scenario
    run = Run(name, 8)
    events = exp5_collusion.SCENARIO[:3]
    assert [(e.kind, e.member) for e in events] == [
        (EventKind.LEAVE, 2),
        (EventKind.LEAVE, 7),
        (EventKind.JOIN, 9),
    ]
    traces = [run.apply(e.kind, e.member) for e in events]
    scene = Scene(
        f"exp5-{name}-collusion",
        "Exp 5 · collusion",
        f"{NAMES[name]} — Collusion of two former members",
        "Experiment 5 · u2 and u7 pool every key they ever held and attack epochs "
        "neither was in",
    )
    attack.begin(scene, run, 0, RIGHT)
    s = scene.step(
        "u2 and u7 are members today, but will leave at different times and then work "
        "together."
    )
    for m in PAIR:
        s.node(
            nid(leaf_of(run.traces[0].after, m).id),
            state=ADVERSARY,
            tag="COLLUDER",
        )

    for i, m in enumerate(PAIR):
        keep = ["gone2"] if i else []
        first, _ = attack.rekey(
            scene,
            run,
            traces[i],
            (EventKind.LEAVE, m),
            RIGHT,
            spot=SPOTS[m],
            keep=keep,
            intro=f"u{m} leaves (epoch {i + 1}). "
            + (
                "u7 is still a member, so it legitimately learns the new key."
                if i == 0
                else "From now on neither of the two is a member."
            ),
        )
    keep = ["gone2", "gone7"]
    attack.rekey(
        scene,
        run,
        traces[2],
        (EventKind.JOIN, 9),
        RIGHT,
        keep=keep,
        intro="u9 joins (epoch 3). Epochs 2 and 3 are the targets: no colluder was a "
        "member.",
    )

    keys = run.keys_of(*PAIR)
    held = sum(len(run.scheme.keyring(MemberId(m)).history) for m in PAIR)
    s = scene.step(
        f"The colluders pool their key rings: {held} keys, plus everything computable "
        "from them and the public transcript."
    )
    attack.calm(s)
    for i, m in enumerate(PAIR):
        s.packet(
            [f"gone{m}", (1648, 440)],
            [f"u{m}'s keys"],
            "replay",
            at=350 + 200 * i,
            dur=1500,
            dock=(-130 if i == 0 else 130, 0),
        )
    pool = [_ring_row(run, 2), _ring_row(run, 7)]
    s.panel(
        "pool",
        at=2300,
        x=PANEL[0],
        y=PANEL[1],
        w=PANEL[2],
        title="Pooled key ring",
        tone="adv",
        rows=[{"text": t, "mark": m} for t, m in pool]
        + [{"text": f"closure: {len(keys)} distinct keys", "mark": None}],
    )

    all_refs = {a.ref for m in PAIR for a in run.scheme.keyring(MemberId(m)).history}
    for epoch in (2, 3):
        trace = traces[epoch - 1]
        why = (
            "Each new root needs the current secret of one of its two children, and "
            "the pool has neither."
            if name == "tgdh"
            else "Each wrapper is a key they never had, or a newer version of one they "
            "had."
        )
        if name != "tgdh":
            assert all(
                w.wrapper not in all_refs
                for msg in trace.outcome.messages
                for w in msg.wraps
            )
        assert not run.reads(keys, epoch)
        s = scene.step(f"Attack on epoch {epoch} with the whole pool. {why}")
        s.delpanel("pool", 0)
        s.delpanel("log", 0)
        s.packet(
            [nid(trace.after.root), (1648, 440)],
            [f"epoch {epoch} traffic"],
            "replay",
            dur=1500,
            dock=(0, 0),
            result="bad",
        )
        attack.log(
            s,
            "log",
            *PANEL,
            f"Pool vs epoch {epoch}",
            attack.attempt_rows(run, keys, epoch, "the pool"),
            at=1500,
        )

    own = [run.reads(keys, e) for e in range(4)]
    assert own == [True, True, False, False]
    s = scene.step(
        "Control: the same pool does open every epoch one of them was in, so the "
        "attack code works. It just finds nothing new."
    )
    s.delpanel("log", 0)
    attack.log(
        s,
        "log",
        *PANEL,
        "Control",
        [
            ("epoch 0 (both in): opens", "ok"),
            ("epoch 1 (u7 in): opens", "ok"),
            ("epoch 2 (neither): closed", "blocked"),
            ("epoch 3 (neither): closed", "blocked"),
        ],
    )

    total, won, passed, former = _full_experiment(name)
    assert won == 0 and passed == total
    s = scene.step(
        "Pooling old keys gives the union of what each could already read, and nothing "
        "more."
    )
    s.delpanel("log")
    verdict(
        s,
        "Verdict: collusion blocked",
        [
            ("Epochs 2 and 3 stay unreadable to u2 + u7", "ok"),
            (
                f"Full experiment: every group of 2 or more of {{{users(former)}}}",
                None,
            ),
            (f"{won} of {total} coalitions read an epoch none of them was in", "ok"),
            (f"{passed} of {total} opened all of their own epochs (control)", "ok"),
        ],
        tone="good",
    )
    return scene


def scenes() -> list[Scene]:
    return [collusion_scene(n) for n in ("star", "lkh", "tgdh")]
