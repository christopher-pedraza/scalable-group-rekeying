"""What the security scenes share: running a verified group, showing a rekey in two
steps, and logging what an adversary tries."""

from collections.abc import Iterable, Sequence

from scalable_group_rekeying.crypto import fingerprint, unwrap, wrap_context
from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.types import (
    Batch,
    Epoch,
    Event,
    EventKind,
    Fault,
    KeyRef,
    MemberId,
    SchemeConfig,
    Snapshot,
)
from scalable_group_rekeying.verifier import Verifier, can_read, closure
from visualizer.storyboard import controller, tgdh
from visualizer.storyboard.controller import SEED, ids
from visualizer.storyboard.scene import (
    ADVERSARY,
    BAD,
    NEW,
    OLD,
    Point,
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
    users,
)
from visualizer.storyboard.trace import Trace, traced

NAMES = {"star": "Star", "lkh": "LKH", "tgdh": "TGDH"}
Change = tuple[EventKind, int]
Row = tuple[str, str | None]
PAST = {EventKind.JOIN: "joins", EventKind.LEAVE: "leaves", EventKind.REJOIN: "rejoins"}


class Run:
    """A group under the simulator and the verifier, with the trace of every batch."""

    def __init__(
        self, name: str, size: int, fault: Fault = Fault.NONE, sign: bool = True
    ) -> None:
        config = SchemeConfig(seed=SEED, fault=fault, sign=sign)
        self.name = name
        self.verifier = Verifier()
        self.simulator = Simulator(make_scheme(name, config), [self.verifier])
        self.scheme = self.simulator.scheme
        self.traces = [
            traced(self.scheme, lambda: self.simulator.init(ids(*range(1, size + 1))))
        ]

    def apply(self, kind: EventKind, member: int) -> Trace:
        epoch = len(self.simulator.epochs)
        event = Event(100 + epoch, kind, MemberId(member))
        trace = traced(self.scheme, lambda: self.simulator.apply(Batch.single(event)))
        self.traces.append(trace)
        return trace

    def keys_of(self, *members: int) -> frozenset[bytes]:
        """Everything computable from every key these people ever held and the whole
        transcript: the verifier's closure."""
        known = [
            a.key for m in members for a in self.scheme.keyring(MemberId(m)).history
        ]
        return closure(known, self.simulator.transcript, self.scheme.config.dh)

    def reads(self, keys: Iterable[bytes], epoch: int) -> bool:
        return can_read(keys, self.simulator.transcript.data[epoch])

    def opens(
        self, keys: Iterable[bytes], epoch: Epoch, index: int, which: int
    ) -> bool:
        """Whether any of keys decrypts wrap `which` of message `index` of an
        epoch."""
        w = self.traces[epoch].outcome.messages[index].wraps[which]
        context = wrap_context(w.wrapper, w.payloads, epoch)
        return any(unwrap(k, w.blob, context) is not None for k in keys)


def draw(
    step: Step,
    name: str,
    snapshot: Snapshot,
    right: float,
    keep: Iterable[str] = (),
) -> None:
    module = tgdh if name == "tgdh" else controller
    if name == "lkh":
        controller.controller_box(step, snapshot)
    draw_tree(
        step,
        snapshot,
        module.positions(snapshot, right),
        module.label,
        keep=keep,
    )


def hud(step: Step, run: Run, epoch: int, at: int | None = None) -> None:
    record = run.simulator.epochs[epoch]
    name = key(record.group_ref)
    if run.name == "tgdh":
        name = f"HKDF({name})"
    step.hud(at, epoch=epoch, key=f"{name} · {fingerprint(record.group_key)}")


def begin(scene: Scene, run: Run, epoch: int, right: float) -> None:
    s = scene.setup()
    snapshot = run.traces[epoch].after
    draw(s, run.name, snapshot, right)
    hud(s, run, epoch)


def park(
    step: Step,
    run: Run,
    before: Snapshot,
    member: int,
    spot: Point,
    *,
    at: int | None = None,
    state: str = ADVERSARY,
    tag: str = "ADVERSARY",
) -> None:
    """Moves a departing member's leaf out of the tree, to spot."""
    module = tgdh if run.name == "tgdh" else controller
    leaf = leaf_of(before, member)
    props = module.label(leaf, before)
    if run.name == "tgdh":
        props["bk"] = ""
    current = step.scene.nodes[nid(leaf.id)]
    step.node(
        f"gone{member}",
        at,
        **props,
        x=current["x"],
        y=current["y"],
        state=state,
        tag=tag,
    )
    step.delete(nid(leaf.id), at)
    step.deledge(f"e{leaf.parent}-{leaf.id}", at)
    start = step.t if at is None else at
    step.node(f"gone{member}", start + 500, x=spot[0], y=spot[1])


def rekey(
    scene: Scene,
    run: Run,
    trace: Trace,
    change: Change,
    right: float,
    *,
    spot: Point | None = None,
    intro: str = "",
    note: str = "",
    keep: Sequence[str] = (),
) -> tuple[Step, Step]:
    """One membership change in two steps: the tree and keys change, then the
    messages go out."""
    kind, member = change
    before, after = trace.before, trace.after
    assert before is not None
    old, new = by_id(before), by_id(after)
    changed = [n for n in new if n in old and new[n].version != old[n].version]

    first = scene.step(
        intro
        or f"u{member} {PAST[kind]}. "
        + (
            "The sponsor draws a new share; every secret above its leaf changes."
            if run.name == "tgdh"
            else "Keys on the changed path get new versions."
        )
    )
    if kind is EventKind.LEAVE:
        park(first, run, before, member, spot or controller.parked(0), at=350)
    for n in changed:
        if nid(n) in first.scene.nodes:
            first.node(nid(n), at=900, state=BAD, tag=None)
    draw(first, run.name, after, right, keep=[*keep, f"gone{member}"])
    # draw() already placed the new labels; hold the old ones back until they change
    for n in changed:
        if n in old:
            module = tgdh if run.name == "tgdh" else controller
            first.node(nid(n), at=first.t + 1, **module.label(old[n], before))
            first.node(nid(n), at=1900, **module.label(new[n], after), state=NEW)
    for n in new:
        if n not in old:
            first.node(nid(n), at=1900, state=NEW, tag=None)
    # a faulty scheme can give a "new" key the bytes of an earlier one
    seen = {
        node.key_fp
        for t in run.traces[: after.epoch]
        for node in t.after.nodes
        if node.key_fp
    }
    reused = [
        n for n in new if (n not in old or n in changed) and new[n].key_fp in seen
    ]
    assert not reused or run.scheme.config.fault is not Fault.NONE
    for n in reused:
        first.node(nid(n), at=1901, state=BAD, tag="SAME BYTES")
    hud(first, run, after.epoch, at=2000)

    second = scene.step(note or _traffic(run, trace))
    for i, message in enumerate(trace.outcome.messages):
        if run.name == "tgdh":
            sent = [
                e.node
                for e in message.blinded
                if e.bk and (e.node.node in changed or e.node.node not in old)
            ] or [message.blinded[-1].node]
            tgdh.broadcast(second, after, message, sent, at=350 + 2200 * i)
        else:
            for j, w in enumerate(message.wraps):
                controller.send_wrap(
                    second, after, trace, message, w, at=350 + 200 * j + 1700 * i
                )
    return first, second


def _traffic(run: Run, trace: Trace) -> str:
    messages = trace.outcome.messages
    if run.name == "tgdh":
        senders = users(m.sender for m in messages if m.sender is not None)
        return (
            f"Signed broadcasts of blinded keys from {senders}. Everyone watching, "
            "adversary included, sees them."
        )
    wraps = sum(len(m.wraps) for m in messages)
    return (
        f"{count(len(messages), 'signed message')}, {count(wraps, 'wrap')}. All "
        "traffic is public: the adversary records it too."
    )


def attempt_rows(run: Run, keys: frozenset[bytes], epoch: int, who: str) -> list[Row]:
    """What an adversary holding keys can do with the rekey messages of an epoch,
    one line per ciphertext (Star, LKH) or about the root secret (TGDH)."""
    trace = run.traces[epoch]
    rows: list[Row] = []
    if run.name == "tgdh":
        snapshot = trace.after
        nodes = by_id(snapshot)
        root = nodes[snapshot.root]
        name = f"k{root.id}.{root.version}"
        for child in root.children:
            c = nodes[child]
            # a member below the node holds the secret of its current version
            below = MemberId(members_under(nodes, child)[-1])
            secret = run.scheme.keyring(below).get(KeyRef(c.id, c.version))
            assert secret is not None
            has = secret in keys
            older = [
                f"k{c.id}.{v}"
                for v in range(c.version)
                if any(
                    run.scheme.keyring(MemberId(m)).get(KeyRef(c.id, v)) in keys
                    for m in run.scheme._rings
                )
            ]
            stale = f" (only the old {older[-1]})" if older and not has else ""
            rows.append(
                (
                    f"{name} via k{c.id}.{c.version}: {who} "
                    + ("has it" if has else f"lacks it{stale}"),
                    "breach" if has else "blocked",
                )
            )
        read = run.reads(keys, epoch)
        rows.append(
            (
                f"epoch {epoch} message: {'DECRYPTED' if read else 'cannot decrypt'}",
                "breach" if read else "blocked",
            )
        )
        return rows
    for index, message in enumerate(trace.outcome.messages):
        for which, w in enumerate(message.wraps):
            opened = run.opens(keys, Epoch(epoch), index, which)
            wrapper = key(w.wrapper)
            rows.append(
                (
                    "{"
                    + ", ".join(key(p) for p in w.payloads)
                    + "}~"
                    + wrapper
                    + (" opens" if opened else f": no key {wrapper}"),
                    "breach" if opened else "blocked",
                )
            )
    return rows


def log(
    step: Step,
    panel_id: str,
    x: float,
    y: float,
    w: float,
    title: str,
    rows: Sequence[Row],
    *,
    every: int = 550,
    at: int = 350,
    tone: str = "adv",
) -> int:
    """A panel whose rows appear one at a time."""
    for i in range(len(rows)):
        card(
            step, panel_id, x, y, w, title, rows[: i + 1], tone=tone, at=at + every * i
        )
    return at + every * len(rows)


def reset(step: Step, run: Run, epoch: int, right: float) -> None:
    """Back to the tree of an epoch, for a second run of the same events."""
    scene = step.scene
    for node_id in list(scene.nodes):
        step.delete(node_id, 0)
    for edge_id in list(scene.edges):
        step.deledge(edge_id, 0)
    for panel_id in list(scene.panels):
        step.delpanel(panel_id, 0)
    snapshot = run.traces[epoch].after
    module = tgdh if run.name == "tgdh" else controller
    if run.name == "lkh":
        controller.controller_box(step, snapshot)
    draw_tree(
        step,
        snapshot,
        module.positions(snapshot, right),
        module.label,
        at=100,
        states={},
    )
    hud(step, run, epoch, at=100)


def calm(step: Step, at: int = 0) -> None:
    """Takes the "new" and "invalid" colours off the tree."""
    for node_id, props in list(step.scene.nodes.items()):
        if node_id.startswith("n") and (
            props.get("state", OLD) != OLD or props.get("tag")
        ):
            step.node(node_id, at, state=OLD, tag=None)
