"""The scene format the page plays, and the helpers that draw key trees into it.

A scene is a list of steps. A step has a caption and timed actions: nodes, edges and
panels that appear, change or move, and packets that travel between nodes. Times are
milliseconds from the start of the step, at 1x speed. Coordinates are on the 1920x1080
stage. Text may use "~" to start a subscript, which ends at the next space, comma or
bracket: "{k0.1}~k1.0" is the repo's notation for k0.1 encrypted under k1.0.
"""

from collections.abc import Callable, Iterable, Mapping, Sequence
from itertools import pairwise
from typing import Any

from scalable_group_rekeying.types import KeyRef, NodeSnapshot, Snapshot, Wrap

Props = dict[str, Any]
Point = tuple[float, float]

LEAD = 350  # before the first action of a step
TRANSIT = 1800  # one packet from sender to destination
FAN = 900  # from a packet's destination to the members under it
HOLD = 1500  # still time at the end of a step
MIN_STEP = 3800

NEW, OLD, BAD = "new", "unchanged", "invalid"
SPONSOR, JOIN, LEAVE, GONE, ADVERSARY = "sponsor", "join", "leave", "left", "adversary"


def key(ref: KeyRef) -> str:
    """The repo's UI name for a key: k<node>.<version>."""
    return f"k{ref.node}.{ref.version}"


def wrap_label(w: Wrap) -> str:
    """{payload, payload}_wrapper."""
    return "{" + ", ".join(key(p) for p in w.payloads) + "}~" + key(w.wrapper)


def users(members: Iterable[int]) -> str:
    return ", ".join(f"u{m}" for m in members)


def nid(node: int) -> str:
    return f"n{node}"


def count(n: int, word: str) -> str:
    if n == 1:
        return f"{n} {word}"
    plural = f"{word[:-1]}ies" if word.endswith("y") and word != "key" else f"{word}s"
    return f"{n} {plural}"


class Step:
    def __init__(self, scene: "Scene", caption: str) -> None:
        self.scene = scene
        self.caption = caption
        self.actions: list[Props] = []
        self.t = LEAD  # where the next action goes unless it says otherwise
        self.end = 0  # when the last motion finishes
        self.hold = HOLD

    def _put(self, op: str, at: int | None, length: int = 600, **rest: Any) -> int:
        at = self.t if at is None else at
        self.actions.append({"at": at, "op": op, **rest})
        self.end = max(self.end, at + length)
        return at

    def wait(self, ms: int) -> None:
        self.t += ms

    def node(self, node_id: str, at: int | None = None, **props: Any) -> None:
        self.scene.nodes.setdefault(node_id, {}).update(props)
        self._put("node", at, 800, id=node_id, props=props)

    def delete(self, node_id: str, at: int | None = None) -> None:
        self.scene.nodes.pop(node_id, None)
        self._put("del", at, id=node_id)

    def edge(self, edge_id: str, at: int | None = None, **props: Any) -> None:
        self.scene.edges.setdefault(edge_id, {}).update(props)
        self._put("edge", at, id=edge_id, props=props)

    def deledge(self, edge_id: str, at: int | None = None) -> None:
        self.scene.edges.pop(edge_id, None)
        self._put("deledge", at, id=edge_id)

    def panel(self, panel_id: str, at: int | None = None, **props: Any) -> None:
        self.scene.panels.add(panel_id)
        self._put("panel", at, id=panel_id, props=props)

    def delpanel(self, panel_id: str, at: int | None = None) -> None:
        if panel_id in self.scene.panels:
            self.scene.panels.discard(panel_id)
            self._put("delpanel", at, id=panel_id)

    def hud(self, at: int | None = None, **props: Any) -> None:
        self._put("hud", at, 0, props=props)

    def packet(
        self,
        path: Sequence[str | Point],
        lines: Sequence[str],
        kind: str,
        *,
        at: int | None = None,
        dur: int = TRANSIT,
        fan: Sequence[str] = (),
        fan_from: str | None = None,
        dock: Point | str | None = None,
        result: str | None = None,
    ) -> int:
        """Sends a labelled packet along path. Returns when it and its fan have
        arrived. result "ok" or "bad" stamps a tick or a cross on arrival."""
        at = self.t if at is None else at
        done = at + dur + (FAN if fan else 0)
        self._put(
            "packet",
            at,
            done - at,
            dur=dur,
            path=[list(p) if isinstance(p, tuple) else p for p in path],
            lines=list(lines),
            kind=kind,
            fan=list(fan),
            fanFrom=fan_from,
            dock=list(dock) if isinstance(dock, tuple) else dock,
            result=result,
        )
        return done

    def after(self, ms: int = 0) -> None:
        """Moves the cursor past everything added so far."""
        self.t = self.end + ms

    def data(self) -> Props:
        reading = 1200 + 38 * len(self.caption)
        length = max(MIN_STEP, self.end + self.hold, reading)
        return {
            "caption": self.caption,
            "ms": length,
            "actions": sorted(self.actions, key=lambda a: a["at"]),
        }


class Scene:
    def __init__(
        self, scene_id: str, section: str, title: str, subtitle: str, note: str = ""
    ) -> None:
        self.id, self.section = scene_id, section
        self.title, self.subtitle, self.note = title, subtitle, note
        self.steps: list[Step] = []
        # what exists after the steps added so far, for the helpers that diff
        self.nodes: dict[str, Props] = {}
        self.edges: dict[str, Props] = {}
        self.panels: set[str] = set()
        self.initial: Step | None = None

    def setup(self) -> Step:
        """Actions that are already in place when the scene starts."""
        self.initial = Step(self, "")
        return self.initial

    def step(self, caption: str) -> Step:
        step = Step(self, caption)
        self.steps.append(step)
        return step

    def data(self) -> Props:
        return {
            "id": self.id,
            "section": self.section,
            "title": self.title,
            "subtitle": self.subtitle,
            "note": self.note,
            "initial": [] if self.initial is None else self.initial.data()["actions"],
            "steps": [s.data() for s in self.steps],
        }


# ---------- trees ----------


def by_id(snapshot: Snapshot) -> dict[int, NodeSnapshot]:
    return {n.id: n for n in snapshot.nodes}


def path_up(nodes: Mapping[int, NodeSnapshot], node: int) -> list[int]:
    """node and everything above it."""
    path = [node]
    while (parent := nodes[path[-1]].parent) is not None:
        path.append(parent)
    return path


def leaf_of(snapshot: Snapshot, member: int) -> NodeSnapshot:
    return next(n for n in snapshot.nodes if n.member == member)


def members_under(nodes: Mapping[int, NodeSnapshot], node: int) -> list[int]:
    n = nodes[node]
    if n.member is not None:
        return [n.member]
    return [m for child in n.children for m in members_under(nodes, child)]


def tree_positions(
    snapshot: Snapshot, x0: float, x1: float, top: float, bottom: float
) -> dict[int, Point]:
    """Leaves evenly spaced from left to right, parents centred over their children,
    one row per depth."""
    nodes = by_id(snapshot)
    order: list[int] = []
    depth: dict[int, int] = {}

    def walk(node: int, d: int) -> None:
        depth[node] = d
        if not nodes[node].children:
            order.append(node)
        for child in nodes[node].children:
            walk(child, d + 1)

    walk(snapshot.root, 0)
    width = (x1 - x0) / len(order)
    x = {leaf: x0 + width * (i + 0.5) for i, leaf in enumerate(order)}

    def centre(node: int) -> float:
        if node not in x:
            xs = [centre(c) for c in nodes[node].children]
            x[node] = (xs[0] + xs[-1]) / 2
        return x[node]

    centre(snapshot.root)
    deepest = max(depth.values()) or 1
    row = (bottom - top) / deepest
    return {n: (x[n], top + depth[n] * row) for n in nodes}


def tree_size(positions: Mapping[int, Point]) -> tuple[int, float]:
    """The node width and type size that fit without nodes touching each other."""
    rows: dict[int, list[float]] = {}
    for x, y in positions.values():
        rows.setdefault(round(y), []).append(x)
    gaps = [b - a for xs in rows.values() for a, b in pairwise(sorted(xs))]
    levels = [b - a for a, b in pairwise(sorted(rows))]
    width = min(198.0, min(gaps, default=300) - 12)
    # rows closer than this leave no room for a tall node and the tag above it
    down = min(levels, default=300) / 170
    return round(width), round(min(1.0, width / 160, down), 2)


Labeller = Callable[[NodeSnapshot, Snapshot], Props]


def draw_tree(
    step: Step,
    snapshot: Snapshot,
    positions: Mapping[int, Point],
    label: Labeller,
    *,
    at: int | None = None,
    old: Mapping[int, NodeSnapshot] | None = None,
    states: Mapping[int, str] | None = None,
    keep: Iterable[str] = (),
) -> None:
    """Makes the stage show snapshot's tree. Nodes listed in old are labelled with
    that earlier key, for the moment between a tree change and the new keys. Tree
    nodes that are gone are removed, except those in keep."""
    scene = step.scene
    wanted = {nid(n.id) for n in snapshot.nodes}
    for node_id in list(scene.nodes):
        if node_id.startswith("n") and node_id not in wanted and node_id not in keep:
            step.delete(node_id, at)
    edges = {
        f"e{n.parent}-{n.id}": (n.parent, n.id)
        for n in snapshot.nodes
        if n.parent is not None
    }
    for edge_id in list(scene.edges):
        if edge_id.startswith("e") and edge_id not in edges:
            step.deledge(edge_id, at)
    for edge_id, (parent, child) in edges.items():
        if edge_id not in scene.edges:
            step.edge(edge_id, at, a=nid(parent), b=nid(child))
    width, scale = tree_size(positions)
    for node in snapshot.nodes:
        shown = node if old is None or node.id not in old else old[node.id]
        props = label(shown, snapshot)
        x, y = positions[node.id]
        props.update(x=round(x), y=round(y), s=scale)
        if node.member is not None or snapshot.scheme != "star":
            props["w"] = width
        if states is not None:
            props["state"] = states.get(node.id, OLD)
            props["tag"] = None
        current = scene.nodes.get(nid(node.id), {})
        changed = {k: v for k, v in props.items() if current.get(k, ...) != v}
        if changed:
            step.node(nid(node.id), at, **changed)


def verdict(
    step: Step,
    title: str,
    rows: Sequence[tuple[str, str | None]],
    *,
    tone: str = "neutral",
    at: int | None = None,
) -> None:
    """A large card in the middle of the stage that sums a scene up."""
    step.panel(
        "verdict",
        at,
        overlay=True,
        title=title,
        tone=tone,
        rows=[{"text": text, "mark": mark} for text, mark in rows],
    )
    step.hold = 3500


def card(
    step: Step,
    panel_id: str,
    x: float,
    y: float,
    w: float,
    title: str,
    rows: Sequence[tuple[str, str | None]],
    *,
    tone: str = "neutral",
    at: int | None = None,
) -> None:
    step.panel(
        panel_id,
        at,
        x=x,
        y=y,
        w=w,
        title=title,
        tone=tone,
        rows=[{"text": text, "mark": mark} for text, mark in rows],
    )
