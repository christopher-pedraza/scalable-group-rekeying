# @Zeyad

"""Logical Key Hierarchy (LKH), and the design decisions behind it.

KEYS
A trusted controller keeps a tree of keys with at most `degree` children per node
(SchemeConfig.degree, 4 by default). Each member sits on a leaf whose key it shares
with the controller; every other node's key is known to exactly the members below it.
A member holds every key on the path from its leaf to the root, and the root's key is
the group key.

- Keys are fresh bytes from self.keys, never derived from old ones. A node that gets a
  new key keeps its id and bumps its version; a new node gets a new id at version 0.
- A leaf key never changes. It is handed over at registration (not modelled), so it
  is learned directly, not through a message.

TREE SHAPE
- Initial group: a balanced tree. The members are split into `degree` groups of
  nearly equal size, recursively, from left to right. A lone member still gets a
  root above its leaf, so the root is never a member's leaf.
- Join and rejoin: the member gets a new leaf in the shallowest node with a free slot
  (breadth first, left to right). If every node is full, the shallowest leaf is split:
  a new node takes its place, with that leaf and the joiner below it.
- Leave: the leaf is removed, and so is any node left with no children. A node left
  with one child stays; a later join can fill it.
- The root keeps its node id for the life of the group.

REKEYING A BATCH
1. Remove the leavers, then add the joiners.
2. Every node on the path from a leaver's place or a joiner's leaf up to the root must
   change. Each gets one new key per batch, deepest first, so a parent is handled
   after all its changed children.
3. A node with a leaver below it: its new key is wrapped under the key of each child
   (the child's new key if it changed too). The leaver held the old key, so that
   can't be used.
4. A node with only joiners below it (group-oriented, as in Wong et al.): its new key
   is wrapped once under its own old key, which everyone below it already holds. A
   node created by a split has no old key, so it is wrapped under its other child.
5. All of those wraps go in one multicast. Each joiner also gets one unicast: every
   key on its path, in a single wrap under its leaf key.

Cost of a leave: about degree * log_degree(n) wraps. Of a join: about log_degree(n) + 1.

ACCEPTING A MESSAGE
As in Star: only the controller may rekey, and a member opens every wrap whose wrapper
key is anywhere in its ring, repeating until nothing new opens (a key from one wrap
opens the next one up the path). It completes an epoch when it learns a newer version
of the root.

FAULTS
Supported: NONE, STALE_KEY_REUSE, WRAP_UNDER_DEPARTED and SKIP_ANCESTOR.
- STALE_KEY_REUSE: every changed node keeps its old bytes, with a new version.
- WRAP_UNDER_DEPARTED: nodes with a leaver below them are wrapped under their own old
  key, as if the batch had only joins, so the leaver can open them.
- SKIP_ANCESTOR: the lowest node above a leaver that isn't the root keeps its old key,
  and its parent is still wrapped under it, so the leaver follows the path to the new
  root. With nothing between the leaver and the root, there is nothing to skip.
"""

from collections import deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field

from scalable_group_rekeying.crypto import fingerprint
from scalable_group_rekeying.scheme import DeliveryResult, RekeyScheme
from scalable_group_rekeying.types import (
    Batch,
    Epoch,
    EventKind,
    Fault,
    KeyRef,
    MemberId,
    NodeSnapshot,
    RekeyMessage,
    SchemeConfig,
    Snapshot,
    Wrap,
    WrapEdge,
)


# eq=False so nodes are compared by identity, not by their fields
@dataclass(slots=True, eq=False)
class _Node:
    """One node of the key tree, held by the controller."""

    ref: KeyRef
    key: bytes
    member: MemberId | None = None  # set on a leaf only
    parent: "_Node | None" = field(default=None, repr=False)
    children: list["_Node"] = field(default_factory=list, repr=False)


def _path(node: _Node) -> list[_Node]:
    """node and every node above it, ending with the root."""
    path = [node]
    while path[-1].parent is not None:
        path.append(path[-1].parent)
    return path


def _nodes(root: _Node) -> Iterator[_Node]:
    """Every node of the tree, breadth first, left to right."""
    queue = deque([root])
    while queue:
        node = queue.popleft()
        yield node
        queue.extend(node.children)


def _depth(node: _Node) -> int:
    """Edges from node up to the root."""
    return len(_path(node)) - 1


def _rekey_order(node: _Node) -> tuple[int, int]:
    """Sort key for rekeying: deepest first, then by node id. A set of nodes has no
    fixed order, so without the id, a seed wouldn't always give the same run."""
    return -_depth(node), node.ref.node


def _size(node: _Node) -> int:
    """Members below node; 1 for a leaf."""
    if node.member is not None:
        return 1
    return sum(_size(child) for child in node.children)


class LKH(RekeyScheme):
    name = "lkh"
    supports_batch = True
    supported_faults = frozenset(
        {
            Fault.NONE,
            Fault.STALE_KEY_REUSE,
            Fault.WRAP_UNDER_DEPARTED,
            Fault.SKIP_ANCESTOR,
        }
    )

    def __init__(self, config: SchemeConfig) -> None:
        """Sets up a scheme that has no group yet."""
        if config.degree < 2:
            raise ValueError("degree must be at least 2")
        super().__init__(
            config
        )  # setups randomness, cost counter, key rings and signing keys

        # controller side, secret
        self._root: _Node | None = None
        self._leaves: dict[MemberId, _Node] = {}  # member -> its leaf
        # member side: what each member stores about itself
        self._member_ref: dict[MemberId, KeyRef] = {}  # newest root key it learned
        self._completed: dict[MemberId, Epoch] = {}  # the epoch it learned it in
        # for the UI
        self._changed: frozenset[KeyRef] = frozenset()  # rekeyed by the last batch
        self._edges: tuple[WrapEdge, ...] = ()  # wrapper -> payload arrows

    # ---- tree helpers ----

    def _new_node(self, member: MemberId | None = None) -> _Node:
        """A new node with a fresh key at version 0. A leaf's key goes straight into
        its member's ring, as the registration handover."""
        node = _Node(KeyRef(self._next_node(), 0), self.keys.key(), member)
        if member is not None:
            self._leaves[member] = node
            self.keyring(member).learn(node.ref, node.key, self.epoch)
        return node

    def _build(self, members: Sequence[MemberId]) -> _Node:
        """A balanced tree over members, left to right: the members are split into
        `degree` groups of nearly equal size, each built the same way."""
        if len(members) == 1:
            return self._new_node(members[0])
        node = self._new_node()
        groups = min(self.config.degree, len(members))
        for i in range(groups):  # group sizes differ by at most one
            start = i * len(members) // groups
            end = (i + 1) * len(members) // groups
            child = self._build(members[start:end])
            child.parent = node
            node.children.append(child)
        return node

    def _add_leaf(self, member: MemberId) -> list[_Node]:
        """Gives member a new leaf in the shallowest node with a free slot, or splits
        the shallowest leaf if the tree is full. Returns the nodes created, leaf
        last."""
        assert self._root is not None
        created: list[_Node] = []
        spot = next(
            (
                n
                for n in _nodes(self._root)
                if n.member is None and len(n.children) < self.config.degree
            ),
            None,
        )
        if spot is None:  # the tree is full: split the shallowest leaf
            # find the shallowest leaf and make it an internal node
            old_leaf = next(n for n in _nodes(self._root) if n.member is not None)
            spot = self._new_node()
            created.append(spot)
            parent = old_leaf.parent
            assert parent is not None  # a full tree's root has children
            parent.children[parent.children.index(old_leaf)] = spot
            spot.parent = parent
            old_leaf.parent = spot
            spot.children.append(old_leaf)
        # add new member to the new internal node
        leaf = self._new_node(member)
        leaf.parent = spot
        spot.children.append(leaf)
        created.append(leaf)
        return created

    def _remove_leaf(self, member: MemberId) -> _Node:
        """Removes member's leaf, and every node it leaves with no children. Returns
        the lowest node still in the tree that was above it."""
        leaf = self._leaves.pop(member)
        node = leaf.parent
        assert node is not None  # the root is never a member's leaf
        node.children.remove(leaf)
        # Keep deleting nodes with no children
        while not node.children and node.parent is not None:
            parent = node.parent
            parent.children.remove(node)
            node = parent
        return node

    def _send(self, messages: Sequence[RekeyMessage]) -> None:
        """Delivers each message to its recipient, or to every current member if it
        is a multicast, and keeps the wrap arrows for the UI."""
        for msg in messages:
            if msg.recipient is not None:
                targets = [msg.recipient]
            else:  # multicast: every current member
                targets = sorted(self._leaves)
            for member in targets:
                self.deliver(member, msg)
        # For UI
        self._edges = tuple(
            WrapEdge(w.wrapper.node, p.node)
            for msg in messages
            for w in msg.wraps
            for p in w.payloads
        )

    # ---- rekeying ----

    def _init(self, batch: Batch) -> Sequence[RekeyMessage]:
        """Builds a balanced tree over the initial members, then sends every key
        wrapped under each of its children's keys in one multicast."""

        # Build returns the head of the subtree it built
        tree = self._build([event.member for event in batch.events])
        if tree.member is not None:  # a lone member still gets a root above its leaf
            self._root = self._new_node()
            tree.parent = self._root
            self._root.children.append(tree)
        else:
            self._root = tree
        nodes = list(_nodes(self._root))
        # deepest first, so the multicast lists each path from the leaves up
        inner = sorted((n for n in nodes if n.member is None), key=_rekey_order)
        wraps = tuple(
            self._wrap(child.ref, child.key, [(node.ref, node.key)])
            for node in inner
            for child in node.children
        )
        messages = [self._signed(RekeyMessage(self.epoch, sender=None, wraps=wraps))]
        self._changed = frozenset(n.ref for n in nodes)
        self._send(messages)
        return messages

    def _apply(self, batch: Batch) -> Sequence[RekeyMessage]:
        """Rekeys once for a batch of joins, rejoins and leaves: changes the tree, gives
        every node on a changed path a new key, deepest first, and sends them."""
        assert self._root is not None
        root = self._root
        fault = self.config.fault

        # Change the tree: leavers first, then joiners. Remember the lowest node that
        # was above each leaver: it and everything above it saw a leave
        leavers = [e.member for e in batch.events if e.kind is EventKind.LEAVE]
        joiners = sorted(
            e.member for e in batch.events if e.kind is not EventKind.LEAVE
        )
        after_leave: set[_Node] = set()
        lowest: list[_Node] = []
        for member in leavers:
            node = self._remove_leaf(member)
            lowest.append(node)
            after_leave.update(_path(node))
        created: set[_Node] = set()
        for member in joiners:
            created.update(self._add_leaf(member))
        joiner_leaves = {self._leaves[m] for m in joiners}

        # Every node above a leaver or a joiner changes, except the joiners' leaves,
        # which were made with their key. SKIP_ANCESTOR spares the lowest non-root node
        # above the first leaver
        changing: set[_Node] = set(after_leave)
        for leaf in joiner_leaves:
            changing.update(_path(leaf)[1:])
        # Two leavers can empty the same node, which is then gone from the tree
        changing &= set(_nodes(root))
        if fault is Fault.SKIP_ANCESTOR and lowest and lowest[0] is not root:
            changing.discard(lowest[0])

        # Deepest first, so every changed child has its new key before its parent;
        # ties by node id, so a seed always gives the same keys and messages.
        # New nodes already have a fresh key; the others draw one, or keep their bytes
        # with STALE_KEY_REUSE, and bump the version
        old: dict[_Node, tuple[KeyRef, bytes]] = {}
        order = sorted(changing, key=_rekey_order)
        for node in order:
            if node in created:
                continue
            old[node] = (node.ref, node.key)
            reuse = fault is Fault.STALE_KEY_REUSE
            node.ref = KeyRef(node.ref.node, node.ref.version + 1)
            node.key = node.key if reuse else self.keys.key()

        # Wrap each new key for the members already below it. Joiners get theirs in
        # the unicasts below, so their leaves are never used as wrappers here
        wraps: list[Wrap] = []
        for node in order:
            payload = [(node.ref, node.key)]
            under_old = node not in after_leave or fault is Fault.WRAP_UNDER_DEPARTED
            if node in old and under_old:
                old_ref, old_key = old[node]
                wraps.append(self._wrap(old_ref, old_key, payload))
            else:
                for child in node.children:
                    if child not in joiner_leaves:
                        wraps.append(self._wrap(child.ref, child.key, payload))
        messages = [
            self._signed(RekeyMessage(self.epoch, sender=None, wraps=tuple(wraps)))
        ]

        # Each joiner gets every key on its path in one wrap under its leaf key
        for member in joiners:
            leaf = self._leaves[member]
            path = [(n.ref, n.key) for n in _path(leaf)[1:]]
            wrap = self._wrap(leaf.ref, leaf.key, path)
            msg = RekeyMessage(self.epoch, sender=None, recipient=member, wraps=(wrap,))
            messages.append(self._signed(msg))

        self._changed = frozenset(n.ref for n in changing | created)
        self._send(messages)
        return messages

    # ---- global view ----

    def members(self) -> frozenset[MemberId]:
        """Who has a leaf; empty before init()."""
        return frozenset(self._leaves)

    def group_key(self) -> tuple[KeyRef, bytes]:
        """The ref and bytes of the root's current key."""
        assert self._root is not None
        return self._root.ref, self._root.key

    def height(self) -> int:
        """Edges from the root to the deepest leaf."""
        assert self._root is not None
        return max(_depth(leaf) for leaf in self._leaves.values())

    def member_group_key(self, member: MemberId) -> tuple[KeyRef, bytes] | None:
        """The newest root key member learned, read from its own ring. Old if it has
        left or missed an update. None if it never got one."""
        ref = self._member_ref.get(member)
        if ref is None:
            return None
        key = self.keyring(member).get(ref)
        return None if key is None else (ref, key)

    # ---- member side ----

    def deliver(self, member: MemberId, msg: RekeyMessage) -> DeliveryResult:
        """Has member check msg and open every wrap it can, using only its own ring and
        the newest epoch it completed. Used for honest members and adversaries."""
        rejected = DeliveryResult(False, ())
        ring = self._rings.get(member)
        if (
            ring is None  # never joined, so it has no keys at all
            or msg.recipient not in (None, member)
            or msg.sender is not None  # only the controller rekeys in LKH
            or msg.epoch <= self._completed.get(member, Epoch(-1))  # old or replayed
            or not self._signature_ok(msg)
        ):
            return rejected

        # Open every wrap whose wrapper key member holds. A key from one wrap opens
        # the next one up the path, so repeat until nothing new opens. Each wrap is
        # tried once
        learned: list[KeyRef] = []
        tried: set[int] = set()
        progress = True
        while progress:
            progress = False
            for i, w in enumerate(msg.wraps):
                wkey = ring.get(w.wrapper)
                if i in tried or wkey is None:
                    continue
                tried.add(i)
                keys = self._unwrap(w, wkey, msg.epoch)
                if keys is None:  # tampered, or a different key under the same ref
                    continue
                for ref, key in zip(w.payloads, keys, strict=True):
                    if ring.get(ref) is None:
                        ring.learn(ref, key, msg.epoch)
                        learned.append(ref)
                        progress = True

        # A newer version of the root completes the epoch. The root's id is public
        assert self._root is not None
        current = self._member_ref.get(member)
        for ref in learned:
            if ref.node == self._root.ref.node and (current is None or ref > current):
                current = ref
                self._member_ref[member] = ref
                self._completed[member] = msg.epoch

        return DeliveryResult(True, tuple(learned)) if learned else rejected

    # ---- UI ----

    def snapshot(self, viewer: MemberId | None = None) -> Snapshot:
        """The tree at the current epoch for the UI, with keys shown only as
        fingerprints. With a viewer, marks the keys it holds."""
        assert self._root is not None
        ring = self._rings.get(viewer) if viewer is not None else None
        nodes = tuple(
            NodeSnapshot(
                id=n.ref.node,
                parent=None if n.parent is None else n.parent.ref.node,
                children=tuple(c.ref.node for c in n.children),
                member=n.member,
                size=_size(n),
                version=n.ref.version,
                key_fp=fingerprint(n.key),
                changed=n.ref in self._changed,
                held=ring is not None and ring.get(n.ref) is not None,
            )
            for n in _nodes(self._root)
        )
        return Snapshot(
            scheme=self.name,
            epoch=self.epoch,
            root=self._root.ref.node,
            nodes=nodes,
            viewer=viewer,
            last_event=self.last_event,
            wrap_edges=self._edges,
        )
