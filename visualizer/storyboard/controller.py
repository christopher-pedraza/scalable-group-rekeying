"""Star and LKH operations: a trusted controller wraps new keys for the members."""

from collections.abc import Sequence

from scalable_group_rekeying.crypto import fingerprint
from scalable_group_rekeying.lkh import LKH
from scalable_group_rekeying.scheme import RekeyScheme, make_scheme
from scalable_group_rekeying.types import (
    Batch,
    Event,
    EventKind,
    MemberId,
    NodeSnapshot,
    RekeyMessage,
    SchemeConfig,
    Snapshot,
    Wrap,
)
from visualizer.storyboard.scene import (
    BAD,
    GONE,
    JOIN,
    LEAVE,
    NEW,
    OLD,
    Point,
    Props,
    Scene,
    Step,
    by_id,
    card,
    count,
    draw_tree,
    leaf_of,
    members_under,
    nid,
    path_up,
    tree_positions,
    users,
    wrap_label,
)
from visualizer.storyboard.trace import Trace, traced

SEED = 1
NAMES = {"star": "Star", "lkh": "LKH"}


def ids(*numbers: int) -> list[MemberId]:
    return [MemberId(n) for n in numbers]


def new_group(name: str, size: int, **config: object) -> tuple[RekeyScheme, Trace]:
    settings = SchemeConfig(seed=SEED, **config)  # type: ignore[arg-type]
    scheme = make_scheme(name, settings)
    trace = traced(scheme, lambda: scheme.init(ids(*range(1, size + 1))))
    return scheme, trace


def label(node: NodeSnapshot, snapshot: Snapshot) -> Props:
    """What a Star or LKH node shows."""
    k = f"k{node.id}.{node.version}"
    if snapshot.scheme == "star":
        if node.member is None:
            return {"kind": "ctrl", "title": "Controller", "lines": [f"TEK {k}"]} | {
                "fp": node.key_fp
            }
        return {
            "kind": "member",
            "title": f"u{node.member}",
            "lines": [f"KEK {k}"],
            "fp": node.key_fp,
        }
    if node.member is not None:
        return {
            "kind": "member",
            "title": f"u{node.member}",
            "lines": [f"leaf {k}"],
            "fp": node.key_fp,
        }
    role = "TEK" if node.id == snapshot.root else "KEK"
    return {"kind": "key", "title": f"{role} {k}", "lines": [], "fp": node.key_fp}


def positions(snapshot: Snapshot, right: float = 1900) -> dict[int, Point]:
    if snapshot.scheme == "star":
        root = by_id(snapshot)[snapshot.root]
        width = (right - 20) / len(root.children)
        place: dict[int, Point] = {
            child: (20 + width * (i + 0.5), 750)
            for i, child in enumerate(root.children)
        }
        place[snapshot.root] = (min(960.0, (right + 20) / 2), 335)
        return place
    return tree_positions(snapshot, 20, right, 290, 800)


def controller_box(step: Step, snapshot: Snapshot) -> None:
    """LKH draws the controller beside the tree. In Star it is the root itself."""
    if snapshot.scheme == "lkh":
        step.node("ctrl", kind="ctrl", title="Controller", lines=[], x=185, y=290)
        step.edge("ctrl-root", a="ctrl", b=nid(snapshot.root), style="channel")


def hud(step: Step, snapshot: Snapshot, at: int | None = None) -> None:
    root = by_id(snapshot)[snapshot.root]
    name = f"k{root.id}.{root.version}"
    step.hud(at, epoch=snapshot.epoch, key=f"{name} · {root.key_fp}")


def route(snapshot: Snapshot, node: int) -> list[str]:
    """From the controller down the tree to node."""
    down = [nid(n) for n in reversed(path_up(by_id(snapshot), node))]
    return down if snapshot.scheme == "star" else ["ctrl", *down]


def send_wrap(
    step: Step,
    snapshot: Snapshot,
    trace: Trace,
    message: RekeyMessage,
    w: Wrap,
    *,
    at: int | None = None,
    skip: Sequence[int] = (),
) -> int:
    """One ciphertext of message: it travels to the node whose key wraps it, then
    reaches the members who learn a key from it."""
    nodes = by_id(snapshot)
    wrapper = w.wrapper.node
    learners = [
        m
        for m, refs in trace.learned(message).items()
        if m not in skip
        and set(w.payloads) & set(refs)
        and m in members_under(nodes, wrapper)
    ]
    kind = "multicast" if message.recipient is None else "unicast"
    if snapshot.scheme == "star" and wrapper == snapshot.root:
        # under the old TEK: one ciphertext, read by everyone who stayed
        root = step.scene.nodes[nid(snapshot.root)]
        return step.packet(
            [nid(snapshot.root), (root["x"], root["y"] + 150)],
            [wrap_label(w)],
            kind,
            at=at,
            fan=[nid(leaf_of(snapshot, m).id) for m in learners],
            fan_from=nid(snapshot.root),
            dock=(0, 0),
        )
    leaf = nodes[wrapper].member is not None
    dock: str | None = None
    if snapshot.scheme == "lkh" and wrapper == snapshot.root:
        dock = "right"
    return step.packet(
        route(snapshot, wrapper),
        [wrap_label(w)],
        kind,
        at=at,
        fan=[] if leaf else [nid(leaf_of(snapshot, m).id) for m in learners],
        dock=dock,
    )


def registration(step: Step, snapshot: Snapshot, member: int, at: int) -> None:
    """The leaf key reaches the member outside the protocol."""
    leaf = leaf_of(snapshot, member)
    word = "KEK" if snapshot.scheme == "star" else "leaf"
    step.packet(
        route(snapshot, leaf.id),
        [f"{word} k{leaf.id}.0"],
        "oob",
        at=at,
    )


def parked(i: int) -> Point:
    """Where departed members wait, at the top right."""
    return (1800 - 215 * i, 300)


# ---------- initial group ----------


def init_scene(name: str) -> Scene:
    scheme, trace = new_group(name, 8)
    snap = trace.after
    nodes = by_id(snap)
    pos = positions(snap)
    message = trace.outcome.messages[0]
    leaves = sorted(
        (n for n in snap.nodes if n.member is not None), key=lambda n: n.member or 0
    )
    inner = [n for n in snap.nodes if n.member is None]
    degree = f" · degree {scheme.config.degree}" if name == "lkh" else ""
    scene = Scene(
        f"{name}-init",
        f"{NAMES[name]} · operations",
        f"{NAMES[name]} — Init: building the group",
        f"8 members{degree} · seed {SEED} · fingerprints = first 8 hex of SHA-256",
    )
    s = scene.step(
        "Eight members ask to form a group. A trusted controller creates every key."
        if name == "star"
        else "Eight members ask to form a group. A trusted controller will manage a "
        "tree of keys for them."
    )
    controller_box(s, snap)
    for i, leaf in enumerate(leaves):
        x, y = pos[leaf.id]
        s.node(
            nid(leaf.id),
            at=300 + 90 * i,
            kind="member",
            title=f"u{leaf.member}",
            lines=[],
            x=round(x),
            y=round(y),
            state=JOIN,
        )
    if name == "star":
        x, y = pos[snap.root]
        s.node(
            nid(snap.root),
            kind="ctrl",
            title="Controller",
            lines=[],
            x=round(x),
            y=round(y),
        )

    if name == "lkh":
        s = scene.step(
            f"Balanced tree: members are split into degree = {scheme.config.degree} "
            "groups of nearly equal size, left to right, recursively. The root's key "
            "will be the TEK."
        )
        for n in inner:
            x, y = pos[n.id]
            s.node(
                nid(n.id),
                kind="key",
                title=f"node {n.id}",
                lines=[],
                x=round(x),
                y=round(y),
            )
        s.wait(500)
        for n in snap.nodes:
            if n.parent is not None:
                s.edge(f"e{n.parent}-{n.id}", a=nid(n.parent), b=nid(n.id))
    else:
        s = scene.step(
            "Star topology: every member hangs directly from the controller, one "
            "branch per member."
        )
        for leaf in leaves:
            s.edge(f"e{snap.root}-{leaf.id}", a=nid(snap.root), b=nid(leaf.id))
    for leaf in leaves:
        s.node(nid(leaf.id), state=OLD)

    word = "individual KEK" if name == "star" else "leaf key"
    s = scene.step(
        f"Registration: controller and member share an {word} out of band. The repo "
        "does not model this handover, so it is not a rekey message."
        if name == "star"
        else "Registration: each member shares its leaf key with the controller out of "
        "band (not modelled, not a rekey message)."
    )
    done = 0
    for i, leaf in enumerate(leaves):
        at = 350 + 160 * i
        registration(s, snap, leaf.member or 0, at)
        done = at + 1800
    for i, leaf in enumerate(leaves):
        s.node(nid(leaf.id), at=350 + 160 * i + 1800, state=NEW, **label(leaf, snap))
    s.t = done

    s = scene.step(
        "The controller draws the TEK, the group key, from fresh random bytes."
        if name == "star"
        else "The controller draws a fresh random key for every inner node. The root "
        "key is the group key (TEK)."
    )
    for n in leaves:
        s.node(nid(n.id), state=OLD)
    for i, n in enumerate(sorted(inner, key=lambda n: -len(path_up(nodes, n.id)))):
        s.node(nid(n.id), at=500 + 350 * i, state=NEW, **label(n, snap))
    hud(s, snap)

    if name == "star":
        s = scene.step(
            f"One signed multicast carries {len(message.wraps)} wraps: the TEK "
            "encrypted under each member's KEK. {key}~wrapper means key encrypted "
            "under wrapper."
        )
        for i, w in enumerate(message.wraps):
            send_wrap(s, snap, trace, message, w, at=350 + 140 * i)
        s = scene.step(
            "Each member opens the one wrap made for it. Everyone now holds exactly "
            "two keys: its own KEK and the TEK."
        )
        root = nodes[snap.root]
        for i, leaf in enumerate(leaves):
            s.node(
                nid(leaf.id),
                at=300 + 120 * i,
                state=NEW,
                lines=[f"KEK k{leaf.id}.0", f"TEK k{root.id}.{root.version} ✓"],
            )
    else:
        low = [w for w in message.wraps if nodes[w.wrapper.node].member is not None]
        high = [w for w in message.wraps if nodes[w.wrapper.node].member is None]
        s = scene.step(
            f"One signed multicast, {len(message.wraps)} wraps (one per tree edge), "
            f"listed deepest first. First: {len(low)} parent keys, each under a "
            "child's leaf key."
        )
        for i, w in enumerate(low):
            send_wrap(s, snap, trace, message, w, at=350 + 130 * i)
        s = scene.step(
            f"Same multicast: the TEK wrapped under each of the {len(high)} child "
            "KEKs. A key opened from one wrap opens the next one up the path."
        )
        for i, w in enumerate(high):
            send_wrap(s, snap, trace, message, w, at=350 + 300 * i)
        first = leaves[0]
        chain = path_up(nodes, first.id)
        held = ", ".join(f"k{n}.{nodes[n].version}" for n in chain)
        s = scene.step(
            f"Every member holds exactly the keys on its path to the root. Example: "
            f"u{first.member} holds {held}."
        )
        for i, held_id in enumerate(chain):
            tag = f"u{first.member} HOLDS"
            s.node(nid(held_id), at=400 + 500 * i, state=NEW, tag=tag)
        for node in snap.nodes:
            if node.id not in chain:
                s.node(nid(node.id), state=OLD)

    s = scene.step(
        f"Group ready at epoch 0. Cost: 1 multicast, {trace.outcome.cost.wraps} wraps, "
        f"{trace.outcome.cost.bytes_on_wire} bytes on the wire."
    )
    for n in snap.nodes:
        s.node(nid(n.id), state=OLD, tag=None)
    return scene


# ---------- membership changes ----------


def insertion_rows(scheme: LKH, before: Snapshot, after: Snapshot, joiner: int) -> str:
    """Where LKH put the joiner, and why, read from the trees before and after."""
    old = by_id(before)
    new = by_id(after)
    parent = new[leaf_of(after, joiner).id].parent
    assert parent is not None
    d = scheme.config.degree
    if parent in old:
        return (
            f"Breadth first, left to right: node {parent} is the shallowest node with "
            f"a free slot ({sum(c in new for c in old[parent].children)} of {d} used). "
            f"u{joiner} goes "
            "under it."
        )
    sibling = next(c for c in new[parent].children if new[c].member != joiner)
    split = new[sibling].member
    return (
        f"Every node is full (degree {d}), so the shallowest leaf, u{split}, is split: "
        f"new node {parent} takes its place, holding it and u{joiner}."
    )


def start(scene: Scene, snapshot: Snapshot, pos: dict[int, Point]) -> None:
    s = scene.setup()
    controller_box(s, snapshot)
    draw_tree(s, snapshot, pos, label, states={})
    hud(s, snapshot)


def rekey_steps(
    scene: Scene,
    scheme: RekeyScheme,
    trace: Trace,
    events: Sequence[tuple[EventKind, int]],
) -> None:
    """The steps of one Star or LKH batch: tree change, invalidation, new keys,
    messages and the result."""
    before, after = trace.before, trace.after
    assert before is not None
    name = after.scheme
    old, new = by_id(before), by_id(after)
    leavers = [m for k, m in events if k is EventKind.LEAVE]
    joiners = sorted(m for k, m in events if k is not EventKind.LEAVE)
    pos = positions(after, 1700 if leavers and name == "star" else 1900)
    old_pos = positions(before)
    changed = [
        n for n in new if n in old and new[n].version != old[n].version
    ]  # existing keys replaced
    created = [n for n in new if n not in old and new[n].member is None]

    if leavers:
        s = scene.step(
            f"{users(leavers)} {'leaves' if len(leavers) == 1 else 'leave'}. "
            + (
                "It knows the current TEK, so that key can no longer protect anything."
                if name == "star" and len(leavers) == 1
                else "They know every key on their paths to the root."
                if len(leavers) > 1
                else "It knows every key on its path to the root."
            )
        )
        for m in leavers:
            leaf = leaf_of(before, m)
            s.node(nid(leaf.id), state=LEAVE)
            s.wait(250)
        for m in leavers:
            for n in path_up(old, leaf_of(before, m).id)[1:]:
                s.node(nid(n), at=1400, state=BAD)

        s = scene.step(
            (
                "The leaf is removed from the tree. The departed member keeps every "
                "key it ever learned."
                if len(leavers) == 1
                else "Both leaves are removed from the tree. The departed members keep "
                "every key they ever learned."
            )
            + (
                " A node left with one child stays; a later join can fill it."
                if name == "lkh"
                and any(n in new and len(new[n].children) == 1 for n in changed)
                else ""
            )
        )
        gone = []
        for i, m in enumerate(leavers):
            leaf = leaf_of(before, m)
            x, y = parked(i)
            s.deledge(f"e{leaf.parent}-{leaf.id}")
            s.node(f"gone{m}", **label(leaf, before), x=round(old_pos[leaf.id][0]))
            s.node(f"gone{m}", y=round(old_pos[leaf.id][1]), state=LEAVE)
            s.delete(nid(leaf.id))
            s.node(f"gone{m}", at=900, x=round(x), y=round(y), state=GONE)
            gone.append(f"gone{m}")
        if not joiners:  # the tree without the leavers, still with its old keys
            draw_tree(
                s,
                after,
                pos,
                label,
                at=1300,
                old={n: node for n, node in old.items() if n in new},
                keep=gone,
            )
        else:  # inner nodes left with no children go; the joiners come next
            for n in old:
                if n not in new and old[n].member is None:
                    s.delete(nid(n), 1300)

    if joiners:
        who = users(joiners)
        returning = any(k is EventKind.REJOIN for k, _ in events)
        if name == "lkh":
            assert isinstance(scheme, LKH)
            where = " ".join(insertion_rows(scheme, before, after, m) for m in joiners)
        else:
            where = "It gets a new leaf directly under the controller."
        s = scene.step(
            f"{who} {'rejoins' if returning else 'joins'}. {where}"
            + (" Its old leaf and key are never reused." if returning else "")
        )
        for m in leavers:
            s.node(f"gone{m}", state=GONE)
        mid = {n: node for n, node in old.items() if n in new}
        draw_tree(
            s,
            after,
            pos,
            label,
            old=mid,
            keep=[f"gone{m}" for m in leavers],
        )
        for n in changed:
            s.node(nid(n), at=900, state=BAD)
        for m in joiners:
            leaf = leaf_of(after, m)
            s.node(nid(leaf.id), state=JOIN, lines=[], fp="")
        for n in created:
            s.node(
                nid(n),
                title=f"node {n}",
                lines=[],
                fp="",
                state=JOIN,
                tag="NEW NODE",
            )

        s = scene.step(
            f"Registration: {who} {'gets' if len(joiners) == 1 else 'get'} a fresh "
            f"{'KEK' if name == 'star' else 'leaf key'}, shared with the controller "
            "out of band (not a rekey message)."
        )
        for m in joiners:
            registration(s, after, m, 350)
            leaf = leaf_of(after, m)
            s.node(nid(leaf.id), at=2150, **label(leaf, after))

    if joiners and not leavers:
        why = (
            f"{users(joiners)} must not read anything sent before now (backward "
            "secrecy), so "
        )
    elif leavers and not joiners:
        why = (
            f"{users(leavers)} must not read anything sent from now on (forward "
            "secrecy), so "
        )
    else:
        why = "Forward and backward secrecy: "
    if name == "star":
        what = "the TEK has to be replaced."
    else:
        extra = f", and {count(len(created), 'new node')} needs one" if created else ""
        what = (
            "every key on the changed paths is invalid: "
            f"{count(len(changed), 'key')} to replace{extra}."
        )
    s = scene.step(why + what)
    for n in changed:
        x, y = pos[n]
        s.node(nid(n), state=BAD, tag=None, x=round(x), y=round(y))
    for n in new:
        x, y = pos[n]
        s.node(nid(n), x=round(x), y=round(y))

    # new keys, in the order the multicast lists them: deepest first
    fresh = sorted(changed + created, key=lambda n: (-len(path_up(new, n)), n))
    s = scene.step(
        "The controller draws a new random TEK (never derived from the old one)."
        if name == "star"
        else "Each changed node gets one fresh random key, deepest first, never "
        "derived from the old one. The version number goes up."
    )
    for i, n in enumerate(fresh):
        s.node(nid(n), at=400 + 700 * i, state=NEW, **label(new[n], after))
    hud(s, after, at=400 + 700 * (len(fresh) - 1))

    multicast = trace.outcome.messages[0]
    # a wrap for a node that did not exist before: it has no old key to use
    for_new = [w for w in multicast.wraps if w.payloads[0].node not in old]
    n_wraps = len(multicast.wraps)
    if name == "star":
        if leavers:
            groups = [
                (
                    f"One signed multicast with {count(n_wraps, 'wrap')}: the new TEK "
                    "under each staying member's KEK, because the leaver holds the old "
                    "TEK.",
                    list(multicast.wraps),
                )
            ]
        else:
            groups = [
                (
                    "Signed multicast with a single wrap: the new TEK under the old "
                    "TEK, which every existing member already holds.",
                    list(multicast.wraps),
                )
            ]
    elif not leavers:
        brand = (
            " A brand-new node has no old key, so its key goes under its other child."
            if for_new
            else ""
        )
        groups = [
            (
                f"Signed multicast, {count(n_wraps, 'wrap')}: each new key under its "
                "own old key, which everyone below already holds (group-oriented "
                "rekeying)." + brand,
                list(multicast.wraps),
            )
        ]
    else:
        deepest = max(len(path_up(new, w.payloads[0].node)) for w in multicast.wraps)
        low = [
            w
            for w in multicast.wraps
            if len(path_up(new, w.payloads[0].node)) == deepest and deepest > 1
        ]
        high = [w for w in multicast.wraps if w not in low]
        groups = []
        if low:
            # a node with only joiners below it is wrapped under its own old key
            joined_only = [w for w in low if w.wrapper.node == w.payloads[0].node]
            note = (
                " A node with only a joiner below it uses its own old key."
                if joined_only
                else ""
            )
            groups.append(
                (
                    f"Signed multicast, {count(n_wraps, 'wrap')}, lower keys first. "
                    "Above a leaver, the new key goes under a child key the leaver "
                    "does not hold." + note,
                    low,
                )
            )
        groups.append(
            (
                "The new TEK is wrapped under each child of the root, using the "
                "child's new key if it changed. No leaver holds any of these.",
                high,
            )
        )
    for caption, wraps in groups:
        s = scene.step(caption)
        for i, w in enumerate(wraps):
            send_wrap(s, after, trace, multicast, w, at=350 + 220 * i, skip=joiners)

    for message in trace.outcome.messages[1:]:
        recipient = message.recipient
        assert recipient is not None
        (w,) = message.wraps
        own = "KEK" if name == "star" else "leaf key"
        s = scene.step(
            f"Unicast to u{recipient} under its own {own}: "
            + (
                "just the new TEK. It never sees the old one."
                if name == "star"
                else f"all {len(w.payloads)} keys on its path, in a single wrap."
            )
        )
        arrive = send_wrap(s, after, trace, message, w)
        s.node(nid(leaf_of(after, recipient).id), at=arrive, state=NEW)

    if leavers:
        sees = "sees" if len(leavers) == 1 else "see"
        holds = "holds" if len(leavers) == 1 else "hold"
        s = scene.step(
            f"{users(leavers)} {sees} the multicast too, but {holds} none of the "
            "wrapper keys, so nothing opens. The new TEK stays secret."
        )
        for i, m in enumerate(leavers):
            held = {a.ref for a in scheme.keyring(MemberId(m)).history}
            opens = [w for w in multicast.wraps if w.wrapper in held]
            assert not opens, "a leaver can open a wrap"
            s.packet(
                [nid(after.root), f"gone{m}"],
                [f"{count(n_wraps, 'wrap')}: no key"],
                "replay",
                dock=(0, 112 + 48 * i),
                result="bad",
            )

    cost = trace.outcome.cost
    root = new[after.root]
    s = scene.step(
        f"Epoch {after.epoch}: every current member holds TEK "
        f"k{root.id}.{root.version}. Cost: {count(cost.wraps, 'wrap')} in "
        f"{cost.messages_multicast} multicast"
        + (
            f" + {count(cost.messages_unicast, 'unicast')}"
            if cost.messages_unicast
            else ""
        )
        + "."
    )
    assert all(
        scheme.member_group_key(m) == scheme.group_key() for m in scheme.members()
    )
    for n in new:
        s.node(nid(n), state=OLD, tag=None)
    if name == "star":
        for m in sorted(scheme.members()):
            leaf = leaf_of(after, m)
            s.node(
                nid(leaf.id),
                at=300 + 90 * m,
                state=NEW,
                lines=[f"KEK k{leaf.id}.0", f"TEK k{root.id}.{root.version} ✓"],
            )
    else:
        s.node(nid(after.root), state=NEW)
    assert fingerprint(scheme.group_key()[1]) == root.key_fp


def change_scene(
    name: str,
    slug: str,
    title: str,
    events: Sequence[tuple[EventKind, int]],
    *,
    size: int = 8,
    history: Sequence[tuple[EventKind, int]] = (),
) -> Scene:
    """A scene for one batch applied to a group of size members, after history."""
    scheme, _ = new_group(name, size)
    for kind, m in history:
        scheme._apply_single(kind, MemberId(m))
    members = len(scheme.members())
    batch = Batch(
        tuple(Event(100 + i, kind, MemberId(m)) for i, (kind, m) in enumerate(events)),
        0.0,
    )
    trace = traced(scheme, lambda: scheme.apply(batch))
    assert trace.before is not None
    degree = f" · degree {scheme.config.degree}" if name == "lkh" else ""
    scene = Scene(
        f"{name}-{slug}",
        f"{NAMES[name]} · operations",
        f"{NAMES[name]} — {title}",
        f"{members} members{degree} · seed {SEED} · {{new key}}~wrapper = encrypted "
        "under wrapper",
    )
    start(scene, trace.before, positions(trace.before))
    intro = f"Epoch {trace.before.epoch}: {members} members share one group key (TEK). "
    intro += (
        "Each also holds its own KEK."
        if name == "star"
        else "Each holds the keys on its path to the root."
    )
    if history:
        done = ", ".join(f"u{m} {kind}d" for kind, m in history).replace(
            "leaved", "left"
        )
        intro += f" Earlier: {done}."
    if len(events) > 1:
        wanted = ", ".join(f"{kind} u{m}" for kind, m in events)
        intro += f" Batch collected: {wanted} — one rekey for all."
    s = scene.step(intro)
    s.wait(200)
    rekey_steps(scene, scheme, trace, events)
    if len(events) > 1:
        separate = _one_by_one(name, size, events)
        card(
            scene.steps[-1],
            "batch",
            20 if name == "star" else 1135,
            185,
            470 if name == "star" else 335,
            "Batching saves work",
            [
                (f"One batch: {trace.outcome.cost.wraps} wraps", "ok"),
                (f"One rekey per event: {separate} wraps", None),
            ],
            tone="good",
        )
    return scene


def _one_by_one(name: str, size: int, events: Sequence[tuple[EventKind, int]]) -> int:
    scheme, _ = new_group(name, size)
    return sum(scheme._apply_single(kind, MemberId(m)).cost.wraps for kind, m in events)


def operation_scenes() -> list[Scene]:
    join, leave, rejoin = EventKind.JOIN, EventKind.LEAVE, EventKind.REJOIN
    scenes: list[Scene] = []
    for name in ("star", "lkh"):
        scenes += [
            init_scene(name),
            change_scene(name, "join", "Join: u9 enters", [(join, 9)]),
            change_scene(name, "leave", "Leave: u3 departs", [(leave, 3)]),
            change_scene(
                name,
                "rejoin",
                "Rejoin: u3 comes back",
                [(rejoin, 3)],
                history=[(leave, 3)],
            ),
            change_scene(
                name,
                "batch",
                "Batch rekey: two leaves and a join",
                [(leave, 3), (leave, 6), (join, 9)],
            ),
        ]
        if name == "lkh":
            scenes.append(
                change_scene(
                    name,
                    "join-split",
                    "Join into a full tree: a leaf is split",
                    [(join, 5)],
                    size=4,
                )
            )
    return scenes
