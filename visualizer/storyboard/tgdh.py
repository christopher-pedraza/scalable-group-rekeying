"""TGDH operations: members agree on the key themselves, led by a sponsor."""

from collections.abc import Sequence

from scalable_group_rekeying.crypto import fingerprint
from scalable_group_rekeying.types import (
    EventKind,
    KeyRef,
    MemberId,
    NodeSnapshot,
    RekeyMessage,
    Snapshot,
)
from visualizer.storyboard.controller import ids, new_group, parked
from visualizer.storyboard.scene import (
    BAD,
    GONE,
    JOIN,
    LEAVE,
    NEW,
    OLD,
    SPONSOR,
    Point,
    Props,
    Scene,
    Step,
    by_id,
    card,
    count,
    draw_tree,
    key,
    leaf_of,
    members_under,
    nid,
    path_up,
    tree_positions,
    users,
)
from visualizer.storyboard.trace import Trace, traced

SUB = "toy 65-bit DH group · seed 1 · K = secret share / node secret (fingerprint)"


def label(node: NodeSnapshot, snapshot: Snapshot) -> Props:
    k = f"k{node.id}.{node.version}"
    props: Props = {
        "fp": f"K {node.key_fp}" if node.key_fp else "",
        "bk": f"BK {node.bk_fp}" if node.bk_fp else "",
    }
    if node.member is not None:
        title = f"u{node.member} · {k}"
        return props | {"kind": "member", "title": title, "lines": []}
    role = "root " if node.id == snapshot.root else ""
    return props | {"kind": "key", "title": f"{role}{k}", "lines": []}


def positions(snapshot: Snapshot, right: float = 1900) -> dict[int, Point]:
    deep = max(len(path_up(by_id(snapshot), n.id)) for n in snapshot.nodes) - 1
    bottom = 835 if deep > 2 else 790
    return tree_positions(snapshot, 20, right, 270, bottom)


def hud(
    step: Step, group: tuple[KeyRef, bytes], epoch: int, at: int | None = None
) -> None:
    ref, group_key = group
    step.hud(at, epoch=epoch, key=f"HKDF({key(ref)}) · {fingerprint(group_key)}")


def node_of(snapshot: Snapshot, ref: KeyRef) -> NodeSnapshot:
    return by_id(snapshot)[ref.node]


def dh_formula(snapshot: Snapshot, parent: int, member: int) -> str:
    """How member computes the secret of parent: its sibling's BK raised to its own
    child's secret."""
    nodes = by_id(snapshot)
    path = path_up(nodes, leaf_of(snapshot, member).id)
    child = path[path.index(parent) - 1]
    (sibling,) = (c for c in nodes[parent].children if c != child)

    def name(n: int) -> str:
        return f"k{n}.{nodes[n].version}"

    return f"{name(parent)} = BK({name(sibling)}) ^ {name(child)} mod p"


def broadcast(
    step: Step,
    snapshot: Snapshot,
    message: RekeyMessage,
    shown: Sequence[KeyRef],
    *,
    headline: str = "",
    at: int | None = None,
    to: Sequence[int] | None = None,
) -> int:
    """The sender's message: from its leaf up to the highest node it announces, then
    to every other member. Returns when it has reached them."""
    nodes = by_id(snapshot)
    sender = message.sender
    assert sender is not None
    path = path_up(nodes, leaf_of(snapshot, sender).id)
    wanted = {r.node for r in shown}
    top = max((i for i, n in enumerate(path) if n in wanted), default=0)
    top = max(top, 1) if len(path) > 1 else 0
    others = to if to is not None else [m for m in snapshot.members if m != sender]
    lines = [headline] if headline else []
    entries = {e.node: e for e in message.blinded}
    blinded = [key(ref) for ref in shown if entries[ref].bk]
    # two blinded keys to a line, so a long path does not cover the tree
    lines += [f"BK {', '.join(blinded[i : i + 2])}" for i in range(0, len(blinded), 2)]
    lines += [f"root {key(ref)}, no BK" for ref in shown if not entries[ref].bk]
    return step.packet(
        [nid(n) for n in path[: top + 1]],
        lines,
        "multicast",
        at=at,
        fan=[nid(leaf_of(snapshot, m).id) for m in others],
        dock="right" if path[top] == snapshot.root else None,
    )


def grouped(learned: dict[int, tuple[KeyRef, ...]]) -> list[tuple[KeyRef, list[int]]]:
    """Which members learned each secret."""
    found: dict[KeyRef, list[int]] = {}
    for member, refs in sorted(learned.items()):
        for ref in refs:
            found.setdefault(ref, []).append(member)
    return sorted(found.items(), key=lambda item: item[0].node)


# ---------- initial group ----------


def init_scene(size: int = 6) -> Scene:
    scheme, trace = new_group("tgdh", size)
    snap = trace.after
    nodes = by_id(snap)
    pos = positions(snap)
    scene = Scene(
        "tgdh-init",
        "TGDH · operations",
        "TGDH — Init: contributory key agreement",
        f"{size} members, no controller · {SUB}",
    )
    leaves = sorted(
        (n for n in snap.nodes if n.member is not None), key=lambda n: n.member or 0
    )

    s = scene.step(
        f"{count(size, 'member').capitalize()}, no controller. Everyone is told the "
        "same tree: balanced, with the left side taking the extra member."
    )
    for i, n in enumerate(sorted(snap.nodes, key=lambda n: -len(path_up(nodes, n.id)))):
        x, y = pos[n.id]
        props = label(n, snap) | {"fp": "", "bk": ""}
        s.node(nid(n.id), at=300 + 80 * i, x=round(x), y=round(y), **props)
    for n in snap.nodes:
        if n.parent is not None:
            s.edge(f"e{n.parent}-{n.id}", at=1500, a=nid(n.parent), b=nid(n.id))

    s = scene.step(
        "Each member draws a random secret share for its leaf. A share never leaves "
        "its owner."
    )
    for i, leaf in enumerate(leaves):
        s.node(nid(leaf.id), at=350 + 200 * i, state=NEW, fp=f"K {leaf.key_fp}")

    holders: dict[int, set[int]] = {}
    for index, message in enumerate(trace.outcome.messages):
        sender = message.sender
        assert sender is not None
        refs = [e.node for e in message.blinded]
        got = grouped(trace.learned(message))
        said = ", ".join(
            f"BK {key(e.node)}" if e.bk else f"the root entry {key(e.node)}"
            for e in message.blinded
        )
        gains = "; ".join(
            f"{users(ms)} {'computes' if len(ms) == 1 else 'compute'} {key(ref)}"
            for ref, ms in got
        )
        rule = (
            " Rule: left to right, each member sends the nodes where it is the "
            "rightmost leaf. BK = alpha^K mod p."
            if index == 0
            else ""
        )
        s = scene.step(
            f"u{sender} broadcasts {said}."
            + (f" Now {gains}." if gains else " No new secret can be computed yet.")
            + rule
        )
        for leaf in leaves:
            s.node(nid(leaf.id), state=OLD)
        for held in holders:
            s.node(nid(held), state=OLD)
        # what the sender computed itself before sending
        for ref in trace.prepared.get(index, ()):
            computed = node_of(snap, ref)
            if computed.member is None:
                holders.setdefault(computed.id, set()).add(sender)
        arrive = broadcast(s, snap, message, refs)
        for ref, entry in zip(refs, message.blinded, strict=True):
            if entry.bk:
                s.node(
                    nid(ref.node),
                    at=arrive - 900,
                    bk=label(nodes[ref.node], snap)["bk"],
                )
        for ref, members in got:
            holders.setdefault(ref.node, set()).update(members)
        for held, who in holders.items():
            total = len(members_under(nodes, held))
            fresh = any(ref.node == held for ref, _ in got)
            shown_now: Props = {
                "fp": f"K {nodes[held].key_fp}",
                "tag": f"{len(who)}/{total} HOLD IT",
            }
            if fresh:
                shown_now["state"] = NEW
            s.node(nid(held), at=arrive, **shown_now)
        if got:
            ref, members = got[-1]
            card(
                s,
                "dh",
                20,
                195,
                500,
                f"u{members[0]} computes",
                [(dh_formula(snap, ref.node, members[0]), None)],
                at=arrive,
            )
        else:
            s.delpanel("dh")

    final = trace.outcome.messages[-1]
    group_ref, group_key = scheme.group_key()
    s = scene.step(
        f"The root entry has arrived and all {size} members hold the root secret. Group"
        f" key = HKDF({key(group_ref)}) = {fingerprint(group_key)}."
    )
    assert final.blinded[-1].node == group_ref
    assert all(
        scheme.member_group_key(m) == scheme.group_key()
        for m in ids(*range(1, size + 1))
    )
    s.delpanel("dh")
    for n in snap.nodes:
        s.node(nid(n.id), state=OLD, tag=None)
    s.node(nid(snap.root), at=700, state=NEW, tag="GROUP KEY")
    hud(s, scheme.group_key(), snap.epoch, at=700)
    cost = trace.outcome.cost
    card(
        s,
        "cost",
        20,
        195,
        520,
        "Cost of init",
        [
            (f"{count(len(trace.outcome.messages), 'broadcast')}", None),
            (f"{cost.modexp_total} exponentiations in total", None),
            (f"{cost.modexp_serial} by the busiest member", None),
        ],
    )
    return scene


# ---------- membership changes ----------


def heights(snapshot: Snapshot) -> dict[int, int]:
    nodes = by_id(snapshot)

    def height(n: int) -> int:
        return max((1 + height(c) for c in nodes[n].children), default=0)

    return {n: height(n) for n in nodes}


def insertion_search(
    before: Snapshot, after: Snapshot, joiner: int
) -> list[tuple[int, list[int], int | None]]:
    """The levels the insertion rule looks at: (depth, nodes from right to left, the
    node chosen there or None). Checked against the tree the core built."""
    nodes, tall = by_id(before), heights(before)
    leaf = leaf_of(after, joiner)
    assert leaf.parent is not None
    (target,) = (c for c in by_id(after)[leaf.parent].children if c != leaf.id)
    levels: list[tuple[int, list[int], int | None]] = []
    level, depth = [before.root], 0
    while level:
        chosen = next((n for n in level if depth + tall[n] < tall[before.root]), None)
        levels.append((depth, level, chosen))
        if chosen is not None:
            assert chosen == target
            return levels
        level = [c for n in level for c in reversed(nodes[n].children)]
        depth += 1
    assert target == before.root
    return levels


def node_name(snapshot: Snapshot, n: int) -> str:
    node = by_id(snapshot)[n]
    return f"u{node.member}" if node.member is not None else f"k{n}.{node.version}"


def change_steps(
    scene: Scene,
    scheme: object,
    trace: Trace,
    kind: EventKind,
    member: int,
    right: float = 1900,
) -> None:
    before, after = trace.before, trace.after
    assert before is not None
    old, new = by_id(before), by_id(after)
    leaving = kind is EventKind.LEAVE
    sponsor_leaf = next(n for n in after.nodes if n.is_sponsor)
    sponsor = sponsor_leaf.member
    assert sponsor is not None
    path = path_up(new, sponsor_leaf.id)
    changed = [n for n in new if n in old and new[n].version != old[n].version]
    pos = positions(after, right)
    # between the tree change and the new keys: old keys, no blinded key on the path
    mid = {n: old[n] for n in new if n in old}

    if leaving:
        s = scene.step(
            f"u{member} leaves. It keeps every secret it ever computed: its share and "
            "every node secret up to the root."
        )
        gone_leaf = leaf_of(before, member)
        s.node(nid(gone_leaf.id), state=LEAVE)
        for n in path_up(old, gone_leaf.id)[1:]:
            s.node(nid(n), at=1300, state=BAD)

        parent = gone_leaf.parent
        assert parent is not None
        (sibling,) = (c for c in old[parent].children if c != gone_leaf.id)
        s = scene.step(
            f"The sibling {'leaf' if old[sibling].member else 'subtree'} "
            f"{node_name(before, sibling)} ({users(members_under(old, sibling))}) "
            "moves up into the parent's place. Sponsor = rightmost leaf under it: "
            f"u{sponsor}."
        )
        x, y = parked(0)
        s.node(
            "gone",
            **label(gone_leaf, before) | {"bk": ""},
            x=round(positions(before, right)[gone_leaf.id][0]),
            y=round(positions(before, right)[gone_leaf.id][1]),
            state=LEAVE,
        )
        s.delete(nid(gone_leaf.id))
        s.deledge(f"e{parent}-{gone_leaf.id}")
        s.node("gone", at=900, x=x, y=y, state=GONE)
        draw_tree(s, after, pos, label, at=1100, old=mid, keep=["gone"])
        s.node(nid(sponsor_leaf.id), at=2300, state=SPONSOR)
        invalid_at = 2900
    else:
        word = "rejoins" if kind is EventKind.REJOIN else "joins"
        leaf = leaf_of(after, member)
        s = scene.step(
            f"u{member} {word}. Membership events are public: each existing member is "
            "told, and works out the new tree and the sponsor by itself."
        )
        s.node(
            nid(leaf.id),
            kind="member",
            title=f"u{member}",
            lines=[],
            fp="",
            bk="",
            x=1770,
            y=290,
            state=JOIN,
        )

        levels = insertion_search(before, after, member)
        s = scene.step(
            "Insertion point: shallowest, rightmost node where pairing a new leaf does "
            "not make the tree taller (depth + height < tree height)."
        )
        tall = heights(before)
        rows: list[tuple[str, str | None]] = []
        full = levels[-1][2] is None
        for i, (depth, level, chosen) in enumerate(levels):
            at = 400 + 1100 * i
            if chosen is None:
                sum_ = f"{depth} + {tall[level[0]]} < {tall[before.root]}"
                rows.append((f"depth {depth}: {sum_} fails", "bad"))
                for n in level:
                    s.node(nid(n), at=at, tag="TOO DEEP", state=OLD)
                    s.node(nid(n), at=at + 1000, tag=None)
            else:
                rows.append(
                    (
                        f"depth {depth}: {node_name(before, chosen)}: {depth} + "
                        f"{tall[chosen]} < {tall[before.root]}",
                        "ok",
                    )
                )
                s.node(nid(chosen), at=at, state=NEW, tag="INSERT HERE")
            if not full:
                title = f"Tree height {tall[before.root]}"
                card(s, "search", 20, 195, 480, title, rows[:], at=at)
        found = levels[-1][2]
        if full:
            at = 400 + 1100 * len(levels)
            s.node(nid(before.root), at=at, state=NEW, tag="INSERT HERE")
            card(
                s,
                "search",
                20,
                195,
                400,
                f"Tree height {tall[before.root]}",
                [
                    (f"depths 0 to {levels[-1][0]}: every node fails", "bad"),
                    ("so pair with the root", "ok"),
                ],
                at=at,
            )
        target = found if found is not None else before.root

        assert leaf.parent is not None
        s = scene.step(
            f"A new node k{leaf.parent}.0 joins {node_name(before, target)} (left) and "
            f"u{member} (right). Sponsor = rightmost leaf under the left child: "
            f"u{sponsor}."
        )
        s.delpanel("search")
        s.node(nid(target), state=OLD, tag=None)
        draw_tree(s, after, pos, label, old=mid)
        created = new[leaf.parent]
        s.node(
            nid(created.id),
            title=label(created, after)["title"],
            fp="",
            bk="",
            state=JOIN,
            tag="NEW NODE",
        )
        s.node(
            nid(leaf.id), title=f"u{member} · k{leaf.id}.0", fp="", bk="", state=JOIN
        )
        s.node(nid(sponsor_leaf.id), at=1500, state=SPONSOR)
        invalid_at = 2200

    for n in changed:
        props: Props = {"bk": ""}
        if n != sponsor_leaf.id:
            props["state"] = BAD
        s.node(nid(n), at=invalid_at, **props)

    messages = trace.outcome.messages
    if not leaving:
        joiner_message = messages[0]
        leaf = leaf_of(after, member)
        s = scene.step(
            f"u{member} draws {'a new' if kind is EventKind.REJOIN else 'its'} secret "
            "share and broadcasts only its blinded key BK = alpha^K mod p."
            + (
                " The share it held before is never reused."
                if kind is EventKind.REJOIN
                else ""
            )
        )
        s.node(nid(leaf.id), at=350, fp=f"K {leaf.key_fp}", state=JOIN)
        entry = joiner_message.blinded[0]
        arrive = broadcast(
            s,
            after,
            joiner_message,
            [entry.node],
            at=1100,
        )
        s.node(nid(leaf.id), at=arrive - 900, bk=f"BK {fingerprint(entry.bk)}")

    s = scene.step(
        f"Sponsor u{sponsor} draws a NEW secret share, so no earlier key can come back."
        " Every key above its leaf has to change."
    )
    s.node(nid(sponsor_leaf.id), at=400, **label(sponsor_leaf, after) | {"bk": ""})
    s.node(nid(sponsor_leaf.id), at=400, state=SPONSOR, tag="NEW SHARE")

    s = scene.step(
        f"u{sponsor} climbs its path: each parent secret = the sibling's BK raised to "
        "the secret below it (mod p). Then it blinds each new secret."
    )
    s.node(nid(sponsor_leaf.id), tag=None)
    formulas: list[tuple[str, str | None]] = []
    for i, n in enumerate(path[1:]):
        at = 400 + 1300 * i
        child = path[i]
        (sibling,) = (c for c in new[n].children if c != child)
        s.node(nid(sibling), at=at, tag="BK USED")
        s.node(nid(sibling), at=at + 1200, tag=None)
        formulas.append((dh_formula(after, n, sponsor), None))
        card(s, "dh", 20, 195, 560, f"Sponsor u{sponsor}", formulas[:], at=at)
        s.node(
            nid(n),
            at=at + 400,
            fp=f"K {new[n].key_fp}",
            state=NEW,
            title=label(new[n], after)["title"],
            tag=None,
        )
    s.node(nid(sponsor_leaf.id), at=400, bk=label(sponsor_leaf, after)["bk"])
    for i, n in enumerate(path[1:-1]):
        s.node(nid(n), at=1300 * (i + 1), bk=label(new[n], after)["bk"])

    message = messages[-1]
    fresh = [new[n] for n in path if n != after.root]
    shown = [KeyRef(n.id, n.version) for n in fresh]
    s = scene.step(
        f"u{sponsor} signs and broadcasts "
        + (
            f"the {len(message.blinded)} nodes on its path"
            if leaving
            else f"the whole tree ({len(message.blinded)} entries; the joiner needs it)"
        )
        + ". The new blinded keys are shown; secrets are never sent."
    )
    s.delpanel("dh")
    broadcast(
        s,
        after,
        message,
        shown,
        headline="" if leaving else "whole tree",
    )

    got = grouped(
        {m: refs for m, refs in trace.learned(message).items() if m != sponsor}
    )
    # lowest node first, one line each, in the order members can compute them
    got.sort(key=lambda item: -len(path_up(new, item[0].node)))
    s = scene.step(
        "Each member climbs its own path with the new BKs, exactly as the sponsor did,"
        " and ends at the same root secret."
    )
    computed: list[tuple[str, str | None]] = []
    for i, (ref, members) in enumerate(got):
        at = 350 + 1500 * i
        for m in members:
            route = [leaf_of(after, m).id]
            while route[-1] != ref.node:
                parent = new[route[-1]].parent
                assert parent is not None
                route.append(parent)
            # only the last hop is drawn: the lower ones were drawn already
            s.packet([nid(route[-2]), nid(ref.node)], [], "compute", at=at, dur=900)
        computed.append((f"{key(ref)}: computed by {users(members)}", "ok"))
        card(s, "dh", 20, 195, 560, "Secrets computed", computed[:], at=at + 900)
        s.node(
            nid(ref.node),
            at=at + 900,
            state=NEW,
            tag=f"{len(members) + 1}/{len(members_under(new, ref.node))} HOLD IT",
        )
    group_ref, group_key = scheme.group_key()  # type: ignore[attr-defined]
    assert all(
        scheme.member_group_key(m) == (group_ref, group_key)  # type: ignore[attr-defined]
        for m in scheme.members()  # type: ignore[attr-defined]
    )

    if leaving:
        held = {a.ref for a in scheme.keyring(MemberId(member)).history}  # type: ignore[attr-defined]
        children = [KeyRef(c, new[c].version) for c in new[after.root].children]
        assert not held & {*children, group_ref}
        s = scene.step(
            f"u{member} hears the broadcast too, but computing {key(group_ref)} needs "
            f"{key(children[0])} or {key(children[1])}, and it holds neither."
        )
        s.packet(
            [nid(after.root), "gone"],
            ["public BKs only"],
            "replay",
            dock=(0, 112),
            result="bad",
        )

    cost = trace.outcome.cost
    s = scene.step(
        f"Epoch {after.epoch}: every current member derives the group key "
        f"HKDF({key(group_ref)}) = {fingerprint(group_key)}. Cost: "
        f"{count(len(messages), 'broadcast')}, {cost.modexp_total} exponentiations "
        f"({cost.modexp_serial} for the busiest member)."
    )
    s.delpanel("dh")
    for n in new:
        s.node(nid(n), **label(new[n], after), state=OLD, tag=None)
    s.node(nid(after.root), at=700, state=NEW, tag="GROUP KEY")
    hud(s, (group_ref, group_key), after.epoch, at=700)


def change_scene(
    slug: str,
    title: str,
    kind: EventKind,
    member: int,
    *,
    size: int = 6,
    history: Sequence[tuple[EventKind, int]] = (),
) -> Scene:
    scheme, _ = new_group("tgdh", size)
    for done, m in history:
        scheme._apply_single(done, MemberId(m))
    members = len(scheme.members())
    previous = scheme.group_key()
    trace = traced(scheme, lambda: scheme._apply_single(kind, MemberId(member)))
    assert trace.before is not None
    scene = Scene(
        f"tgdh-{slug}",
        "TGDH · operations",
        f"TGDH — {title}",
        f"{members} members · {SUB}",
    )
    setup = scene.setup()
    draw_tree(setup, trace.before, positions(trace.before), label, states={})
    hud(setup, previous, trace.before.epoch)
    past = ""
    if history:
        words = {EventKind.LEAVE: "left", EventKind.JOIN: "joined"}
        past = " Earlier: " + ", ".join(f"u{m} {words[k]}" for k, m in history) + "."
    s = scene.step(
        f"Epoch {trace.before.epoch}: {members} members share a group key. Each holds "
        "the secrets on its own path and the blinded keys beside it (co-path)." + past
    )
    s.wait(200)
    change_steps(scene, scheme, trace, kind, member)
    return scene


def operation_scenes() -> list[Scene]:
    join, leave, rejoin = EventKind.JOIN, EventKind.LEAVE, EventKind.REJOIN
    return [
        init_scene(),
        change_scene("join", "Join: u7 enters, sponsor chosen", join, 7),
        change_scene("leave", "Leave: u3 departs, subtree promoted", leave, 3),
        change_scene(
            "rejoin", "Rejoin: u3 comes back", rejoin, 3, history=[(leave, 3)]
        ),
        change_scene(
            "join-full", "Join into a full tree: pair with the root", join, 9, size=8
        ),
    ]
