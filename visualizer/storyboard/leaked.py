"""Experiment 7: one group key leaks to an outsider who recorded all traffic."""

from experiments import common
from experiments import exp7_leaked_key as exp7

from scalable_group_rekeying.crypto import fingerprint, unwrap, wrap_context
from scalable_group_rekeying.games import leaked_key
from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.types import EventKind, Fault, SchemeConfig
from scalable_group_rekeying.verifier import closure
from visualizer.storyboard.attack import NAMES
from visualizer.storyboard.scene import (
    ADVERSARY,
    BAD,
    NEW,
    OLD,
    Scene,
    Step,
    card,
    verdict,
    wrap_label,
)

Y = 470


def _x(epoch: int) -> int:
    return 120 + 210 * epoch


def _run(name: str, fault: Fault) -> Simulator:
    config = SchemeConfig(seed=common.SEED, fault=fault)
    simulator, _ = common.simulate(config, scheme=name, secrecy_every_event=False)
    return simulator


def _timeline(s: Step, sim: Simulator, at: int, every: int = 160) -> None:
    for record in sim.epochs:
        e = record.epoch
        if e == 0:
            event, how = "init", "8 members"
        else:
            (change,) = record.batch.events
            event = f"{change.kind} u{change.member}"
            if sim.scheme.name == "tgdh":
                how = "sponsor path"
            elif change.kind is EventKind.LEAVE:
                how = "under KEKs" if sim.scheme.name == "star" else "child keys"
            else:
                how = "under old key"
        s.node(
            f"ep{e}",
            at=at + every * e,
            kind="epoch",
            title=f"epoch {e}",
            lines=[event, how],
            fp=fingerprint(record.group_key),
            x=_x(e),
            y=Y,
            w=192,
            state=OLD,
            tag=None,
        )
    for left in range(len(sim.epochs) - 1):
        ends = {"a": f"ep{left}", "b": f"ep{left + 1}"}
        s.edge(f"t{left}", at=at + every * (left + 1), **ends)


def _outsider(s: Step, sim: Simulator, leaked: int) -> None:
    s.node(
        "eve",
        kind="member",
        title="Outsider",
        lines=[f"key of epoch {leaked}", "+ all traffic"],
        fp=fingerprint(sim.epochs[leaked].group_key),
        x=960,
        y=770,
        w=300,
        state=ADVERSARY,
        tag="ADVERSARY",
    )
    s.packet(
        [f"ep{leaked}", "eve"],
        [f"LEAKED key, epoch {leaked}"],
        "forged",
        at=700,
        dock=(340, 0),
    )
    s.node(f"ep{leaked}", at=700, state=ADVERSARY, tag="LEAKED")


def _opening(sim: Simulator, keys: frozenset[bytes], epoch: int) -> str:
    """The first ciphertext of an epoch that keys can open."""
    for message in (m for m in sim.transcript.rekeys if m.epoch == epoch):
        for w in message.wraps:
            context = wrap_context(w.wrapper, w.payloads, message.epoch)
            if any(unwrap(k, w.blob, context) is not None for k in keys):
                return f"opens {wrap_label(w)}"
    return ""


def controller_scene(name: str) -> Scene:
    leaked = 4
    sim = _run(name, Fault.NONE)
    dh = sim.scheme.config.dh
    result = leaked_key(sim.transcript, sim.epochs, sim.epochs[leaked].epoch, dh)
    broken = list(result.epochs_broken)
    assert broken == [5, 6, 7]
    keys = closure([sim.epochs[leaked].group_key], sim.transcript, dh)
    scene = Scene(
        f"exp7-{name}-leaked-key",
        "Exp 7 · leaked group key",
        f"{NAMES[name]} — One group key leaks",
        "Experiment 7, fault = none · the shared 9-epoch scenario · fingerprints of "
        "each epoch's group key",
    )
    s = scene.step(
        "Nine epochs of one group. A join sends new keys encrypted under old ones; a "
        "leave cannot, because the leaver holds them."
    )
    _timeline(s, sim, 300)
    s = scene.step(
        f"The group key of epoch {leaked} leaks to an outsider who recorded every "
        "rekey message and data message."
    )
    _outsider(s, sim, leaked)
    for e in broken:
        why = _opening(sim, keys, e)
        event = sim.epochs[e].batch.events[0]
        s = scene.step(
            f"Epoch {e} ({event.kind} u{event.member}): its new key was sent under a "
            "key the outsider can now derive. It reads this epoch too."
        )
        s.packet(["eve", f"ep{e}"], [why], "replay", dock=(0, -130), result="ok")
        s.node(f"ep{e}", at=2150, state=BAD, tag="READ")
    stop = broken[-1] + 1
    event = sim.epochs[stop].batch.events[0]
    s = scene.step(
        f"Epoch {stop} ({event.kind} u{event.member}): a leave. The new key is never "
        "sent under an old group key, so the chain stops."
    )
    assert event.kind is EventKind.LEAVE and not _opening(sim, keys, stop)
    s.packet(
        ["eve", f"ep{stop}"],
        ["nothing opens"],
        "replay",
        dock=(-60, -130),
        result="bad",
    )
    s.node(f"ep{stop}", at=2150, state=NEW, tag="SAFE")
    s = scene.step(
        f"Earlier epochs 0 to {leaked - 1}: no ciphertext encrypts an old key under a "
        "newer one, so the past stays closed."
    )
    for earlier in range(leaked):
        s.packet(
            ["eve", f"ep{earlier}"],
            [],
            "replay",
            at=350 + 150 * earlier,
            result="bad",
        )
        s.node(f"ep{earlier}", at=2400 + 150 * earlier, state=NEW, tag="SAFE")

    games = exp7._play(name, Fault.NONE)
    exposed = [
        f"{i} → {', '.join(map(str, g.epochs_broken))}"
        for i, g in enumerate(games)
        if g.adversary_won
    ]
    s = scene.step(
        "This is the price of the cheap join. It is expected behaviour of the correct "
        "protocol, not an injected fault."
    )
    also = ", ".join(map(str, broken))
    verdict(
        s,
        "Verdict: damage spreads until the next leave",
        [
            (
                f"Leaked epoch {leaked} also reads epochs {also}",
                "bad",
            ),
            (f"It reads no epoch before {leaked}, and none from {stop} on", "ok"),
            (
                f"{len(exposed)} of {len(games)} possible leaks expose another epoch:",
                None,
            ),
            ("leaked → also read:  " + ";   ".join(exposed), None),
        ],
        tone="bad",
    )
    return scene


def tgdh_scene() -> Scene:
    good = _run("tgdh", Fault.NONE)
    bad = _run("tgdh", Fault.NO_SPONSOR_REFRESH)
    dh = good.scheme.config.dh
    scene = Scene(
        "exp7-tgdh-leaked-key",
        "Exp 7 · leaked group key",
        "TGDH — One group key leaks",
        "Experiment 7 · correct run vs fault = no_sponsor_refresh · the shared 9-epoch "
        "scenario",
    )
    for part, sim in (("A", good), ("B", bad)):
        result = leaked_key(sim.transcript, sim.epochs, sim.epochs[0].epoch, dh)
        broken = list(result.epochs_broken)
        if part == "A":
            assert not broken
            s = scene.step(
                "Part A, the correct protocol. Each group key is HKDF(root secret), "
                "and every rekey includes a fresh sponsor share."
            )
            s.hud(badge="DEFENDED · fault = none", tone="good")
            _timeline(s, sim, 300)
        else:
            assert broken == [2]
            s = scene.step(
                "Part B. Injected fault: the sponsor keeps its old share. Compare the "
                "fingerprints of epochs 0 and 2."
            )
            s.hud(badge="VULNERABLE · fault = no_sponsor_refresh", tone="bad")
            s.delpanel("note", 0)
            s.delete("eve", 0)
            _timeline(s, sim, 100, every=60)
            same = sim.epochs[0].group_key == sim.epochs[2].group_key
            assert same
            for e in (0, 2):
                s.node(f"ep{e}", at=1500, state=BAD, tag="SAME KEY")
        s = scene.step(
            "The group key of epoch 0 leaks to an outsider with all traffic."
        )
        _outsider(s, sim, 0)
        if part == "A":
            s = scene.step(
                "The leaked value is an HKDF output, not a node secret: it cannot be "
                "used in a Diffie-Hellman step, so nothing can be derived from it."
            )
            card(
                s,
                "note",
                360,
                195,
                1200,
                "Why the chain cannot start",
                [
                    ("root secret → HKDF → group key  (one way)", None),
                    ("a parent secret needs a child secret and the sibling's BK", None),
                ],
            )
            s = scene.step("It tries every other epoch: none of them opens.")
            for e in range(1, len(sim.epochs)):
                s.packet(
                    ["eve", f"ep{e}"], [], "replay", at=250 + 160 * e, result="bad"
                )
                s.node(f"ep{e}", at=2100 + 160 * e, state=NEW, tag="SAFE")
        else:
            s = scene.step(
                "Epoch 2 uses the very same key (u9 joined and left again with no "
                "refresh), so the old leak reads it."
            )
            s.packet(
                ["eve", "ep2"],
                ["same key as epoch 0"],
                "replay",
                dock=(60, -130),
                result="ok",
            )
            s.node("ep2", at=2150, state=BAD, tag="READ")

    ok = exp7._play("tgdh", Fault.NONE)
    faulty = exp7._play("tgdh", Fault.NO_SPONSOR_REFRESH)
    stale = exp7._play("tgdh", Fault.STALE_KEY_REUSE)
    exposed = [
        f"{i} → {', '.join(map(str, g.epochs_broken))}"
        for i, g in enumerate(faulty)
        if g.adversary_won
    ]
    s = scene.step(
        "Correct TGDH confines a leaked group key to its own epoch. Dropping the "
        "sponsor refresh loses that."
    )
    verdict(
        s,
        "Defended vs vulnerable",
        [
            (
                f"fault = none: {sum(g.adversary_won for g in ok)} of {len(ok)} leaks "
                "read another epoch",
                "ok",
            ),
            (
                f"stale_key_reuse: {sum(g.adversary_won for g in stale)} of "
                f"{len(stale)}",
                "ok",
            ),
            (
                f"no_sponsor_refresh: {sum(g.adversary_won for g in faulty)} of "
                f"{len(faulty)} (leaked → also read: {';  '.join(exposed)})",
                "bad",
            ),
        ],
        tone="bad",
    )
    return scene


def scenes() -> list[Scene]:
    return [controller_scene("star"), controller_scene("lkh"), tgdh_scene()]
