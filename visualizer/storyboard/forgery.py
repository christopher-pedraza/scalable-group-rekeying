"""Experiment 6: a current member sends forged rekey messages, with signing on and off.

The game is games.forged_rekey itself. A hook records what reaches the victim and what
the victim does with it, and the game's randomness is seeded so the file is
reproducible."""

from collections.abc import Sequence
from dataclasses import dataclass
from itertools import permutations
from unittest.mock import patch

from experiments import common, exp6_forgery

from scalable_group_rekeying import games
from scalable_group_rekeying.crypto import KeySource, fingerprint
from scalable_group_rekeying.scheme import DeliveryResult, make_scheme
from scalable_group_rekeying.types import (
    KeyRef,
    MemberId,
    RekeyMessage,
    SchemeConfig,
    Snapshot,
)
from visualizer.storyboard import attack, controller, tgdh
from visualizer.storyboard.attack import NAMES, Row
from visualizer.storyboard.scene import (
    ADVERSARY,
    BAD,
    JOIN,
    NEW,
    OLD,
    Scene,
    Step,
    by_id,
    card,
    count,
    draw_tree,
    key,
    leaf_of,
    nid,
    path_up,
    verdict,
    wrap_label,
)

RIGHT = 1370
ATTACKER, VICTIM = MemberId(6), MemberId(2)
JOINER = 9
# The attacker's own randomness. The group's seed would make it "invent" the group's
# real keys
ATTACKER_SEED = 666


@dataclass
class Arrival:
    message: RekeyMessage
    accepted: bool
    signature_ok: bool
    key_after: tuple[KeyRef, bytes] | None
    genuine: RekeyMessage | None = None  # the original, if this one is forged


@dataclass
class Game:
    sign: bool
    before: Snapshot
    after: Snapshot
    start_key: tuple[KeyRef, bytes]
    real_key: tuple[KeyRef, bytes]
    arrivals: list[Arrival]
    detail: str
    won: bool


def play(name: str, sign: bool) -> Game:
    scheme = make_scheme(name, SchemeConfig(seed=common.SEED, sign=sign))
    scheme.init(common.MEMBERS)
    before = scheme.snapshot()
    start_key = scheme.group_key()
    deliver = scheme.deliver
    arrivals: list[Arrival] = []
    others: set[int] = set()  # ids of messages that reached someone else: genuine
    keep: list[RekeyMessage] = []

    def spy(member: MemberId, msg: RekeyMessage) -> DeliveryResult:
        if member != VICTIM:
            others.add(id(msg))
            keep.append(msg)
            return deliver(member, msg)
        ok = scheme._signature_ok(msg)
        result = deliver(member, msg)
        held = scheme.member_group_key(member)
        arrivals.append(Arrival(msg, result.accepted, ok, held))
        return result

    scheme.deliver = spy  # type: ignore[method-assign]
    with patch.object(games, "KeySource", lambda: KeySource(ATTACKER_SEED)):
        result = games.forged_rekey(scheme, ATTACKER, VICTIM)
    # a forgery reaches only the victim, just before the message it imitates
    pending: list[Arrival] = []
    for arrival in arrivals:
        if id(arrival.message) in others:
            for forged in pending:
                forged.genuine = arrival.message
            pending = []
        else:
            pending.append(arrival)
    assert not pending
    return Game(
        sign,
        before,
        scheme.snapshot(),
        start_key,
        scheme.group_key(),
        arrivals,
        result.detail,
        result.adversary_won,
    )


def _variant(a: Arrival) -> str:
    assert a.genuine is not None
    if a.message.signature == a.genuine.signature:
        return "with the genuine signature"
    if a.message.sender == ATTACKER:
        return "under its own name"
    return "signed with its own key"


def _content(name: str, a: Arrival) -> str:
    assert a.genuine is not None
    if name != "tgdh":
        return "FORGED " + ", ".join(wrap_label(w) for w in a.message.wraps)
    real = {e.node: e.bk for e in a.genuine.blinded}
    fake = [key(e.node) for e in a.message.blinded if e.bk != real[e.node]]
    more = f" +{len(fake) - 2}" if len(fake) > 2 else ""
    return f"FORGED BK* {', '.join(fake[:2])}{more}"


def _who(sender: MemberId | None) -> str:
    return "the controller" if sender is None else f"u{sender}"


def _checks(name: str, a: Arrival, sign: bool) -> list[Row]:
    assert a.genuine is not None
    claimed, expected = a.message.sender, a.genuine.sender
    sender_ok = claimed == expected
    rows: list[Row] = [
        (
            f"claimed sender: {_who(claimed)}"
            + (" — allowed" if sender_ok else " — may not send this"),
            "ok" if sender_ok else "bad",
        )
    ]
    if not sign:
        rows.append(("signature: NOT CHECKED (signing off)", "bad"))
    elif sender_ok:
        rows.append(
            (
                f"signature under {_who(claimed)}'s public key: "
                + ("valid" if a.signature_ok else "INVALID"),
                "ok" if a.signature_ok else "bad",
            )
        )
    else:
        rows.append(("rejected before the signature matters", None))
    rows.append(
        (
            f"u{VICTIM} {'ACCEPTS the forgery' if a.accepted else 'rejects it'}",
            "breach" if a.accepted else "blocked",
        )
    )
    return rows


def route(snapshot: Snapshot, start: int, end: int) -> list[str]:
    """The nodes between two members' leaves, along the tree."""
    nodes = by_id(snapshot)
    up = path_up(nodes, leaf_of(snapshot, start).id)
    down = path_up(nodes, leaf_of(snapshot, end).id)
    meet = next(n for n in up if n in down)
    return [nid(n) for n in up[: up.index(meet) + 1] + down[: down.index(meet)][::-1]]


def _module(name: str):  # type: ignore[no-untyped-def]
    return tgdh if name == "tgdh" else controller


def _stage(s: Step, name: str, game: Game, at: int) -> None:
    """The tree once u9 is announced: new places, old keys, and the actors."""
    module = _module(name)
    old = by_id(game.before)
    new = by_id(game.after)
    mid = {n: old[n] for n in new if n in old}
    if name == "lkh":
        controller.controller_box(s, game.after)
    draw_tree(
        s,
        game.after,
        module.positions(game.after, RIGHT),
        module.label,
        at=at,
        old=mid,
        states={},
    )
    for n in new:
        if n not in old:
            title = "" if new[n].member is None else f"u{new[n].member}"
            props = {"title": title} if title else {}
            s.node(nid(n), at=at, fp="", bk="", lines=[], **props)
    joiner = nid(leaf_of(game.after, JOINER).id)
    s.node(joiner, at=at, state=JOIN, tag="JOINING")
    s.node(
        nid(leaf_of(game.after, ATTACKER).id),
        at=at,
        state=ADVERSARY,
        tag="ATTACKER",
    )
    s.node(nid(leaf_of(game.after, VICTIM).id), at=at, tag="VICTIM")


def _key_card(
    s: Step, game: Game, held: tuple[KeyRef, bytes], at: int, final: bool
) -> None:
    real = held == game.real_key
    if real:
        state, mark = "this is the group key", "ok"
    elif held != game.start_key:
        state, mark = "FAKE KEY, chosen by the attacker", "bad"
    elif final:
        state, mark = "stuck on the old key", "bad"
    else:
        state, mark = "old key, rekey not finished", None
    card(
        s,
        "held",
        1390,
        650,
        515,
        f"u{VICTIM}'s group key",
        [
            (f"holds {key(held[0])} · {fingerprint(held[1])}", None),
            (
                f"real  {key(game.real_key[0])} · {fingerprint(game.real_key[1])}",
                None,
            ),
            (state, mark),
        ],
        at=at,
    )


def _play_arrivals(scene: Scene, name: str, game: Game) -> None:
    module = _module(name)
    victim = nid(leaf_of(game.after, VICTIM).id)
    seen = 0
    for a in game.arrivals:
        if a.genuine is not None:
            variant = _variant(a)
            s = scene.step(
                f"u{ATTACKER} sends a forgery {variant}, just before the genuine "
                "message."
                + (" It carries the attacker's own values." if seen == 0 else "")
            )
            seen += 1
            s.delpanel("checks", 0)
            arrive = s.packet(
                route(game.after, ATTACKER, VICTIM),
                [_content(name, a), variant],
                "forged",
                dock=(165, -112),
                result="ok" if a.accepted else "bad",
            )
            attack.log(
                s,
                "checks",
                1390,
                200,
                515,
                f"u{VICTIM} checks the message",
                _checks(name, a, game.sign),
                at=arrive,
                every=600,
                tone="bad" if a.accepted else "neutral",
            )
            if a.accepted:
                s.node(victim, at=arrive + 1500, state=BAD, tag="FOOLED")
                assert a.key_after is not None
                if a.key_after != game.start_key:
                    _key_card(s, game, a.key_after, arrive + 1500, False)
        else:
            sender = a.message.sender
            assert a.key_after is not None
            done = a.key_after == game.real_key
            if a.accepted:
                text = (
                    f"The genuine message from {_who(sender)} arrives. u{VICTIM} "
                    "accepts it"
                    + (
                        " and now holds the real group key."
                        if done
                        else " and keeps going."
                    )
                )
            else:
                reason = (
                    "it contradicts the forged blinded key already stored"
                    if name == "tgdh"
                    else "the victim already completed this epoch with the fake key"
                )
                text = (
                    f"The genuine message from {_who(sender)} arrives, but u{VICTIM} "
                    f"REJECTS it: {reason}."
                )
            s = scene.step(text)
            s.delpanel("checks", 0)
            if sender is None:
                path = [nid(game.after.root), victim]
                if name == "lkh":
                    path = controller.route(game.after, leaf_of(game.after, VICTIM).id)
            else:
                path = route(game.after, sender, VICTIM)
            arrive = s.packet(
                path,
                [
                    f"genuine, from {_who(sender)}",
                    ", ".join(wrap_label(w) for w in a.message.wraps)
                    if a.message.wraps
                    else count(len(a.message.blinded), "blinded key entry"),
                ],
                "multicast",
                dock=(165, -112),
                result="ok" if a.accepted else "bad",
            )
            _key_card(s, game, a.key_after, arrive, a is game.arrivals[-1])
            if done:
                s.node(victim, at=arrive, state=NEW, tag="SAFE")
    last = scene.steps[-1]
    for n, node in by_id(game.after).items():
        if node.member not in (ATTACKER, VICTIM):
            last.node(
                nid(n), at=2400, **module.label(node, game.after), state=OLD, tag=None
            )


def _totals(name: str, sign: bool) -> tuple[int, int]:
    results = [
        exp6_forgery._play(name, sign, a, v)[0]
        for a, v in permutations(common.MEMBERS, 2)
    ]
    played = [r for r in results if r is not None]
    return sum(r.adversary_won for r in played), len(played)


def forgery_scene(name: str) -> Scene:
    signed, unsigned = play(name, True), play(name, False)
    assert not signed.won and unsigned.won
    scene = Scene(
        f"exp6-{name}-forgery",
        "Exp 6 · forged rekey",
        f"{NAMES[name]} — Insider forges a rekey message",
        f"Experiment 6 · attacker u{ATTACKER}, victim u{VICTIM} · signed (Ed25519) vs "
        "signing off",
    )
    attack_setup = scene.setup()
    module = _module(name)
    if name == "lkh":
        controller.controller_box(attack_setup, signed.before)
    draw_tree(
        attack_setup,
        signed.before,
        module.positions(signed.before, RIGHT),
        module.label,
        states={},
    )
    for part, game in (("A", signed), ("B", unsigned)):
        if part == "A":
            s = scene.step(
                f"Part A, signatures on. u{ATTACKER}, a legitimate member, wants "
                f"u{VICTIM} to accept its own keys during u{JOINER}'s join."
            )
            s.hud(badge="DEFENDED · messages signed", tone="good", epoch=0)
        else:
            s = scene.step(
                "Part B, the control: the same attack with signature checking switched "
                "off."
            )
            for panel in list(scene.panels):
                s.delpanel(panel, 0)
            s.hud(badge="VULNERABLE · signing off", tone="bad", epoch=0)
        _stage(s, name, game, 600)
        _play_arrivals(scene, name, game)

    won_signed, played = _totals(name, True)
    won_unsigned, played_unsigned = _totals(name, False)
    assert won_signed == 0 and won_unsigned == played_unsigned
    rejected = sum(a.genuine is not None for a in signed.arrivals)
    final = unsigned.arrivals[-1].key_after
    outcome = (
        "u2 is cut off: stuck on the old group key"
        if final == unsigned.start_key
        else "u2 holds a key the attacker chose, not the group key"
    )
    if name == "tgdh":
        moral = (
            "A random alpha^z passes the range checks, so only the sender rule and the"
            " signature stop this forgery."
        )
    else:
        assert final is not None and final[1] != unsigned.real_key[1]
        moral = (
            "Holding the wrapping key is not enough: the sender rule and the signature "
            "are what stop an insider."
        )
    s = scene.step(moral)
    s.delpanel("held")
    s.delpanel("checks")
    verdict(
        s,
        "Signed vs unsigned",
        [
            (f"Signed: all {rejected} forgeries to u{VICTIM} rejected", "ok"),
            (
                f"Signed, every attacker/victim pair: attacker won {won_signed} of "
                f"{played} games",
                "ok",
            ),
            ("Signing off: the forgery signed with u6's own key is accepted", "bad"),
            (outcome, "bad"),
            (
                f"Unsigned, every pair: attacker won {won_unsigned} of "
                f"{played_unsigned} games",
                "bad",
            ),
        ],
        tone="bad",
    )
    return scene


def scenes() -> Sequence[Scene]:
    return [forgery_scene(n) for n in ("star", "lkh", "tgdh")]
