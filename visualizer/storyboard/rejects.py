"""The rejected-message cases of the test suite: replay, wrong recipient and
impersonation (tests/test_star.py, tests/test_lkh.py), and bad blinded keys
(tests/test_tgdh.py)."""

from collections.abc import Callable
from dataclasses import replace
from unittest.mock import patch

from scalable_group_rekeying.crypto import (
    KeySource,
    fingerprint,
    int_to_key,
    key_to_int,
    message_bytes,
    sign,
    wrap,
    wrap_context,
)
from scalable_group_rekeying.scheme import DeliveryResult
from scalable_group_rekeying.types import (
    Epoch,
    EventKind,
    KeyRef,
    MemberId,
    RekeyMessage,
    Wrap,
)
from visualizer.storyboard import attack, tgdh
from visualizer.storyboard.attack import NAMES, Row, Run
from visualizer.storyboard.forgery import route
from visualizer.storyboard.scene import (
    ADVERSARY,
    BAD,
    NEW,
    Point,
    Scene,
    Step,
    card,
    draw_tree,
    key,
    leaf_of,
    nid,
    verdict,
    wrap_label,
)

RIGHT = 1370
ATTACKER, VICTIM = MemberId(6), MemberId(2)


def _arrive(
    scene: Scene,
    caption: str,
    path: list[str],
    lines: list[str],
    rows: list[Row],
    victim: str,
    dock: Point = (165, -112),
) -> Step:
    """One rejected message and what the victim checked."""
    s = scene.step(caption)
    s.delpanel("checks", 0)
    arrive = s.packet(path, lines, "forged", dock=dock, result="bad")
    attack.log(
        s,
        "checks",
        1390,
        200,
        515,
        f"{victim} checks the message",
        rows,
        at=arrive,
        every=500,
        tone="neutral",
    )
    return s


def controller_scene(name: str) -> Scene:
    run = Run(name, 8)
    trace = run.apply(EventKind.JOIN, 9)
    scheme = run.scheme
    multicast, unicast = trace.outcome.messages
    scene = Scene(
        f"tests-{name}-rejects",
        "Security tests · rejected messages",
        f"{NAMES[name]} — Replay, wrong recipient, impersonation",
        f"From tests/test_{name}.py · victim u{VICTIM}, attacker u{ATTACKER} · epoch 1 "
        "already complete",
    )
    attack.begin(scene, run, 1, RIGHT)
    after = trace.after
    victim = nid(leaf_of(after, VICTIM).id)
    attacker = nid(leaf_of(after, ATTACKER).id)
    s = scene.step(
        f"u{VICTIM} checks recipient, sender, epoch and signature before it opens any "
        "wrap. u6 tries to get something past it."
    )
    s.node(victim, state=NEW, tag="VICTIM")
    s.node(attacker, state=ADVERSARY, tag="ATTACKER")

    root_ref, root_key = scheme.group_key()
    keys = KeySource(666)  # the attacker's own randomness, not the group's
    fake_ref = KeyRef(root_ref.node, root_ref.version + 1)
    epoch = Epoch(scheme.epoch + 1)
    context = wrap_context(root_ref, (fake_ref,), epoch)
    fake = Wrap(
        root_ref, (fake_ref,), wrap(root_key, keys.key(), context, keys.nonce())
    )
    own = RekeyMessage(epoch, sender=ATTACKER, wraps=(fake,))
    attacker_key = scheme.signing_key(ATTACKER)
    assert attacker_key is not None
    own = replace(own, signature=sign(attacker_key, message_bytes(own)))
    posing = replace(own, sender=None)
    posing = replace(posing, signature=sign(attacker_key, message_bytes(posing)))

    cases = [
        (
            "Replay: u6 re-sends the genuine epoch 1 multicast. u2 already completed "
            "that epoch.",
            multicast,
            ["REPLAYED epoch 1", wrap_label(multicast.wraps[-1])],
        ),
        (
            "Misdirected: the unicast meant for u9 is delivered to u2.",
            unicast,
            ["u9's unicast", wrap_label(unicast.wraps[0])],
        ),
        (
            "Impersonation 1: u6 wraps a fake TEK under the real TEK and signs it as "
            "itself.",
            own,
            ["FORGED, sender u6", wrap_label(fake)],
        ),
        (
            "Impersonation 2: the same fake key, now claiming to be the controller, "
            "signed with u6's key.",
            posing,
            ["FORGED, 'controller'", wrap_label(fake)],
        ),
    ]
    for caption, message, lines in cases:
        completed = scheme._completed[VICTIM]  # type: ignore[attr-defined]
        checks = [
            ("recipient is u2 or everyone", message.recipient in (None, VICTIM)),
            ("sender is the controller", message.sender is None),
            (
                f"epoch {message.epoch} is newer than the last one, {completed}",
                message.epoch > completed,
            ),
            ("signature is valid", scheme._signature_ok(message)),
        ]
        result: DeliveryResult = scheme.deliver(VICTIM, message)
        assert not result.accepted and not all(ok for _, ok in checks)
        rows: list[Row] = [(text, "ok" if ok else "bad") for text, ok in checks]
        rows.append(("REJECTED: nothing changes", "blocked"))
        _arrive(
            scene,
            caption,
            [attacker, nid(after.root), victim]
            if name == "star"
            else route(after, ATTACKER, VICTIM),
            lines,
            rows,
            f"u{VICTIM}",
        )
    assert scheme.member_group_key(VICTIM) == scheme.group_key()
    assert KeySource(666).key() != root_key
    s = scene.step("All four were rejected, and u2 still holds the real group key.")
    s.delpanel("checks")
    verdict(
        s,
        "Verdict: every message rejected",
        [
            ("Replayed message: epoch is not newer", "ok"),
            ("Someone else's unicast: wrong recipient", "ok"),
            ("Member as sender: only the controller rekeys", "ok"),
            ("Fake controller message: invalid signature", "ok"),
            (f"u{VICTIM} still holds {key(root_ref)}, the group key", "ok"),
        ],
        tone="good",
    )
    return scene


def tgdh_scene() -> Scene:
    # signing off, as in the test, so each message is wrong only in what it changes
    run = Run("tgdh", 8, sign=False)
    scheme = run.scheme
    victim_id, leaver = MemberId(1), MemberId(8)
    deliver = scheme.deliver

    def withhold(to: MemberId, msg: RekeyMessage) -> DeliveryResult:
        if to == victim_id:
            return DeliveryResult(False, ())
        return deliver(to, msg)

    before = scheme.snapshot()
    with patch.object(scheme, "deliver", withhold):
        outcome = scheme.leave(leaver)
    after = scheme.snapshot()
    (genuine,) = outcome.messages
    sponsor = genuine.sender
    assert sponsor is not None
    p = scheme.config.dh.p
    width = len(genuine.blinded[0].bk)

    def edit(index: int, **changes: object) -> RekeyMessage:
        entries = list(genuine.blinded)
        entries[index] = replace(entries[index], **changes)  # type: ignore[arg-type]
        return replace(genuine, blinded=tuple(entries))

    other = int_to_key(pow(scheme.config.dh.alpha, 2, p), width)

    def good_then_bad() -> RekeyMessage:
        first = edit(0, bk=other)
        root = replace(first.blinded[-1], bk=other)
        return replace(first, blinded=(*first.blinded[:-1], root))

    cases: list[tuple[str, str, Callable[[], RekeyMessage]]] = [
        ("A blinded key of 0 would make the parent secret predictable.", "BK* = 0",
         lambda: edit(0, bk=int_to_key(0, width))),
        ("A blinded key of 1: every power of 1 is 1.", "BK* = 1",
         lambda: edit(0, bk=int_to_key(1, width))),
        ("A blinded key of p − 1 only ever gives 1 or p − 1.", "BK* = p−1",
         lambda: edit(0, bk=int_to_key(p - 1, width))),
        ("The right data from the wrong member: u2 is not the sponsor.",
         "sender u2, root entry",
         lambda: replace(genuine, sender=MemberId(2), blinded=genuine.blinded[-1:])),
        ("One acceptable fake entry followed by a bad one: nothing from the message "
         "may be kept.", "BK* + root with a BK",
         good_then_bad),
    ]  # fmt: skip

    scene = Scene(
        "tests-tgdh-bad-bk",
        "Security tests · rejected messages",
        "TGDH — Invalid blinded keys are rejected",
        "From tests/test_tgdh.py · 8 members, u8 leaves · signatures off here so each "
        "check is tested alone",
    )
    setup = scene.setup()
    draw_tree(
        setup,
        after,
        tgdh.positions(after, RIGHT),
        tgdh.label,
        old={n.id: n for n in before.nodes if n.id in {a.id for a in after.nodes}},
        states={},
    )
    earlier = {n.id: n for n in before.nodes}
    for node in after.nodes:  # the sponsor's path, waiting for new values
        if node.id in earlier and node.version != earlier[node.id].version:
            setup.node(nid(node.id), state=BAD, tag="AWAITING")
    victim = nid(leaf_of(after, victim_id).id)
    source = nid(leaf_of(after, 2).id)
    s = scene.step(
        f"u8 has left. u1 is waiting for sponsor u{sponsor}'s new blinded keys. An "
        "attacker sends altered copies first."
    )
    s.node(victim, state=NEW, tag="VICTIM")
    s.node(source, state=ADVERSARY, tag="INJECTOR")
    held = (len(scheme.keyring(victim_id).history), scheme.member_group_key(victim_id))
    path = route(after, MemberId(2), victim_id)
    for caption, text, make in cases:
        bad = make()
        sender_ok = bad.sender == sponsor
        root = genuine.blinded[-1].node
        range_ok = all(
            1 < key_to_int(e.bk) < p - 1 for e in bad.blinded if e.node != root
        )
        root_ok = all(e.bk == b"" for e in bad.blinded if e.node == root)
        result = deliver(victim_id, bad)
        assert not result.accepted
        assert not (sender_ok and range_ok and root_ok)
        assert held == (
            len(scheme.keyring(victim_id).history),
            scheme.member_group_key(victim_id),
        )
        rows: list[Row] = [
            (f"sender is the sponsor u{sponsor}", "ok" if sender_ok else "bad"),
            ("every BK has 1 < BK < p − 1", "ok" if range_ok else "bad"),
            ("root entry carries no BK", "ok" if root_ok else "bad"),
            ("REJECTED: nothing is stored", "blocked"),
        ]
        # the label rests in the free corner: the victim's neighbourhood is crowded
        x, y = tgdh.positions(after, RIGHT)[leaf_of(after, victim_id).id]
        corner = (235 - x, 240 - y)
        _arrive(scene, caption, path, ["FORGED", text], rows, "u1", corner)
    result = deliver(victim_id, genuine)
    assert result.accepted
    assert scheme.member_group_key(victim_id) == scheme.group_key()
    s = scene.step(
        "The genuine message still works afterwards: u1 computes the new group key."
    )
    s.delpanel("checks", 0)
    s.packet(
        route(after, sponsor, victim_id),
        [f"genuine, from u{sponsor}", f"{len(genuine.blinded)} entries"],
        "multicast",
        dock=corner,
        result="ok",
    )
    draw_tree(s, after, tgdh.positions(after, RIGHT), tgdh.label, at=2200, states={})
    s.node(victim, at=2200, state=NEW, tag="SAFE")
    card(
        s,
        "done",
        1390,
        200,
        515,
        "u1 afterwards",
        [("accepted, group key matches", "ok")],
        at=2200,
    )
    group_ref, group_key = scheme.group_key()
    s.hud(epoch=scheme.epoch, key=f"HKDF({key(group_ref)}) · {fingerprint(group_key)}")
    s = scene.step(
        "A rejected message changes nothing, so it cannot poison the member."
    )
    s.delpanel("done")
    verdict(
        s,
        "Verdict: bad blinded keys rejected",
        [
            ("BK of 0, 1 and p − 1: outside the accepted range", "ok"),
            ("Entry from a non-sponsor: sender not expected", "ok"),
            ("Partly bad message: rejected as a whole", "ok"),
            ("Genuine message accepted afterwards", "ok"),
        ],
        tone="good",
    )
    return scene


def scenes() -> list[Scene]:
    return [controller_scene("star"), controller_scene("lkh"), tgdh_scene()]
