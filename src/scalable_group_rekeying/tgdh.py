# @Chris

"""Tree-based Group Diffie-Hellman (TGDH), and the design decisions behind it.

KEYS
Each member holds one leaf with a secret share. A node with secret K has the blinded key
BK = alpha^K mod p, and a parent's secret is BK_sibling^(K_child) mod p. The group key
is derive_group_key() of the root secret.

MEMBERSHIP CHANGES
- Join and rejoin: the member gets a new leaf, paired with the shallowest, rightmost
  node where this doesn't make the tree taller, or else with the root. The new leaf is
  the right child of the new parent. The sponsor is the rightmost leaf under the left
  child.
- Leave: the leaver's sibling takes the parent's place. The sponsor is the rightmost
  leaf under that sibling.
- The sponsor draws a new share. Its leaf and every node above it get a new version.
  All other existing nodes, even in a promoted subtree, keep their refs.

MESSAGES
- Initial group: from left to right, each member sends one message with the nodes where
  it is the rightmost leaf.
- Join and rejoin: the joiner sends its leaf, then the sponsor sends the whole tree.
- Leave: the sponsor sends the nodes on its path.

PUBLISHED NODES (BlindedKey)
- A parent goes out with its child refs and a leaf with its member, so messages carry
  the structure of the tree.
- Every parent, including the root, must be published with its children. Without the
  root entry, closure can't derive the root secret from any secret below the root, so
  someone who still holds one goes unnoticed and the run looks clean.
- The root's bk is b"" (also when the root is a lone member's leaf), as nobody needs it.
  Receivers require it to be empty on the root and 1 < bk < p - 1 everywhere else, and
  never store the empty value.

WHAT MEMBERS ARE TOLD
Before any message, an internal announcement (not a RekeyMessage, and not new fields on
Event) tells members the epoch and:
- Initial members: the initial tree with its node ids.
- Existing members: the event, plus the new node ids on a join or rejoin.
- Joiner: its leaf id, the new parent id and the list of other members. The list comes
  from the public events, never from the message being checked.

ACCEPTING A MESSAGE
On top of the contract of RekeyScheme.deliver:
- The epoch must be the announced one.
- The sender must be the expected one: the sponsor, or the joiner for its own leaf. In
  the initial group, each node comes from the rightmost member under it.
- Initial and existing members: each entry (ref, children, member) must match their own
  tree.
- Joiner: the entries form one binary tree; the leaf owners are the listed members plus
  itself, each once; its leaf and parent have the given ids; its leaf is the right child
  and carries the bk it sent; and the sender is the rightmost leaf under its sibling.
- No received value, and no secret computed from it, is stored until the whole message
  passes. A rejected message changes nothing.
- A member completes an epoch only with both the root secret and the root's entry.
- Also rejected: wraps, no entries, a repeated node, a bk not as wide as p, or one that
  differs from the stored value. On a leave, the sponsor may send only its path.

MEMBER STATE
- One private tree per member, with mutable nodes, parent links and a member-to-leaf
  map. No sharing between members is planned.
- Nodes hold no secrets. Those live only in the member's KeyRing, looked up by node.ref,
  so a new version hides the old secret by itself. A node's bk is cleared when its
  version changes. The sponsor finds its old share under its leaf's previous version.
- Once a message passes, nodes keep its KeyRef and bk objects, so members don't each
  hold an equal copy.
- Kept outside the tree: the last completed group key and epoch, and the member's last
  leaf ref, recorded when it leaves. Its tree is then dropped.

FAULTS
Supported: NONE, NO_SPONSOR_REFRESH and STALE_KEY_REUSE. WRAP_UNDER_DEPARTED and
SKIP_ANCESTOR are not.
- NO_SPONSOR_REFRESH: the sponsor keeps its old share. Versions still change as usual,
  so members accept and the verifier reports KEY_REUSE. A join followed by that member
  leaving brings back the earlier group key: test for that finding ("same group key as
  epoch N"), since the join alone already causes others.
- STALE_KEY_REUSE: a rejoiner reuses the last share it held (including one it refreshed
  as sponsor), and the sponsor still refreshes. Nothing leaks: test for KEY_REUSE after
  a leave and a rejoin.

THREAT MODEL AND EXPERIMENTS
- Members follow the protocol, and their signing keys and shares aren't stolen
  (experiment 7 leaks only a group key). Insiders are out of scope, as in the paper.
- An insider could fool a joiner under its own valid signature, so the victim in the
  forgery experiment (6) should be an existing member.
- Forgeries must arrive before the genuine message completes the victim: wrap
  scheme.deliver, and make each fake wrong only in the property being tested.
- Run TGDH with at most 1024 members. The member trees alone take about 250 MB there.
"""

import hashlib
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from itertools import pairwise

from scalable_group_rekeying.crypto import derive_group_key, int_to_key, key_to_int
from scalable_group_rekeying.scheme import DeliveryResult, RekeyScheme
from scalable_group_rekeying.types import (
    Batch,
    BlindedKey,
    Epoch,
    Event,
    EventKind,
    Fault,
    KeyRef,
    MemberId,
    NodeSnapshot,
    RekeyMessage,
    SchemeConfig,
    Snapshot,
)


# eq=False so nodes are compared by identity and not their fields
@dataclass(slots=True, eq=False)
class _Node:
    """One node of a key tree. It holds only public values; a member's secret for it is
    in that member's KeyRing, under ref."""

    ref: KeyRef
    member: MemberId | None = None  # set on a leaf only
    parent: "_Node | None" = field(default=None, repr=False)
    left: "_Node | None" = field(default=None, repr=False)
    right: "_Node | None" = field(default=None, repr=False)
    height: int = 0  # edges down to the deepest leaf
    bk: bytes | None = None  # blinded key, once computed or received

    @property
    def rightmost(self) -> MemberId:
        """The member on the rightmost leaf under this node. This is how sponsors are
        picked"""
        node = self
        while node.right is not None:
            node = node.right
        assert node.member is not None
        return node.member


def _branch(ref: KeyRef, left: _Node, right: _Node) -> _Node:
    """Builds the node above left and right and links them to it."""
    height = 1 + max(left.height, right.height)
    node = _Node(ref, left=left, right=right, height=height)
    left.parent = right.parent = node
    return node


def _path(node: _Node) -> list[_Node]:
    """The node and every node above it, ending at the root."""
    path = [node]
    while (above := path[-1].parent) is not None:
        path.append(above)
    return path


def _sibling(node: _Node) -> _Node:
    """The other child of the node's parent. The root has no sibling."""
    parent = node.parent
    assert parent is not None
    other = parent.right if node is parent.left else parent.left
    assert other is not None
    return other


def _nodes(root: _Node) -> Iterator[_Node]:
    """Yields root and every node under it, parents first and left before right."""
    todo = [root]
    while todo:
        node = todo.pop()
        yield node  # hands out nodes one at a time so the caller can iterate over them
        if node.left is not None and node.right is not None:  # not a leaf
            todo += (node.right, node.left)


def _insertion_point(root: _Node) -> _Node:
    """The node a new leaf gets paired with: the shallowest, rightmost one where this
    doesn't make the tree taller, or else the root."""
    level, depth = [root], 0
    while level:
        for node in level:
            # Pair a node at depth with a new leaf reaches down to depth+node.height+1
            if depth + node.height < root.height:
                return node
        # the next level down, still ordered from right to left
        level = [c for n in level for c in (n.right, n.left) if c is not None]
        depth += 1
    # If every level is full, the new leaf pairs with the root, and the tree grows by 1
    return root


def _renew_path(leaf: _Node, created: _Node | None = None) -> None:
    """Walks from the sponsor's leaf to the root, updating heights, bumping versions and
    clearing blinded keys. The node a join has just created keeps its version."""
    for node in _path(leaf):
        if node.left is not None and node.right is not None:
            node.height = 1 + max(node.left.height, node.right.height)
        if node is not created:
            node.ref = KeyRef(node.ref.node, node.ref.version + 1)
            node.bk = None


def _child_refs(node: _Node) -> tuple[KeyRef, ...]:
    """The refs of node's children, or () for a leaf."""
    if node.left is None or node.right is None:
        return ()
    return (node.left.ref, node.right.ref)


def _read_tree(entries: Sequence[BlindedKey]) -> "_Tree | None":
    """Builds the tree that entries describe, without their blinded keys. Returns None
    unless they describe exactly one binary tree."""
    unused = {entry.node: entry for entry in entries}  # set to remove duplicates
    if len(unused) != len(entries):
        return None  # a repeated node
    numbers = (n for ref in unused for n in (ref.node, ref.version))
    if not all(0 <= n < 2**64 for n in numbers):
        return None  # couldn't be encoded to check the signature (negative or too big)

    children = {ref for entry in entries for ref in entry.children}
    roots = [
        ref for ref in unused if ref not in children
    ]  # the only node nobody lists as a child
    if len(roots) != 1:
        return None

    order: list[BlindedKey] = []  # filled with parents before their children
    todo = [roots[0]]
    while todo:
        entry = unused.pop(todo.pop(), None)
        if entry is None:
            return None  # a missing node, or one with two parents
        if len(entry.children) != (2 if entry.member is None else 0):
            return None  # neither a parent with two children nor a leaf
        order.append(entry)
        todo += entry.children
    if unused:
        return None  # nodes that don't hang from the root (not connected to the tree)

    # children are now built before their parent (bottom up)
    built: dict[KeyRef, _Node] = {}
    for entry in reversed(order):
        if entry.children:
            left, right = (built[ref] for ref in entry.children)
            built[entry.node] = _branch(entry.node, left, right)
        else:  # a leaf
            built[entry.node] = _Node(entry.node, entry.member)
    return _Tree(built[roots[0]])


def _fingerprint(key: bytes) -> str:
    """The first 8 hex characters of SHA-256(key), which identify a key on screen
    without revealing it."""
    return hashlib.sha256(key).hexdigest()[:8]


def _copy(node: _Node) -> _Node:
    """Copies node and everything under it into new nodes, without blinded keys.
    Duplicates the nodes."""
    if node.left is None or node.right is None:  # a leaf
        return _Node(node.ref, node.member)
    return _branch(node.ref, _copy(node.left), _copy(node.right))


@dataclass(slots=True)
class _Tree:
    """One copy of the key tree: its root, and where each member's leaf is."""

    root: _Node
    # filled in from root, not passed to __init__. This way we can copy the tree without
    # copying the leaves dict, and each member can keep its own copy of the tree.
    leaves: dict[MemberId, _Node] = field(init=False)

    def __post_init__(self) -> None:
        """Looks up each member's leaf under root."""
        nodes = _nodes(self.root)
        self.leaves = {n.member: n for n in nodes if n.member is not None}

    def copy(self) -> "_Tree":
        """A copy with its own nodes, for one member to keep and change. Gives you a
        whole new tree."""
        return _Tree(_copy(self.root))

    def add(self, member: MemberId, leaf_ref: KeyRef, parent_ref: KeyRef) -> MemberId:
        """Joins member next to the insertion point, renews the sponsor's path and
        returns the sponsor."""
        target = _insertion_point(self.root)  # decide where to put the new leaf
        above = target.parent  # read it now, as _branch overwrites it
        sponsor = (
            target.rightmost
        )  # select the sponsor as the rightmost leaf under the target insertion point
        self.leaves[member] = _Node(leaf_ref, member)
        created = _branch(
            parent_ref, target, self.leaves[member]
        )  # put old subtree on the left and joiner to the right
        self._replace(target, created, above)  # hangs the new branch where target was
        _renew_path(self.leaves[sponsor], created)  # update nodes in the sponsor's path
        return sponsor

    def remove(self, member: MemberId) -> MemberId:
        """Removes member, moves its sibling up into the parent's place, renews the
        sponsor's path and returns the sponsor."""
        leaf = self.leaves.pop(member)
        parent = leaf.parent
        assert parent is not None  # the last member can't leave
        sibling = _sibling(leaf)
        self._replace(
            parent, sibling, parent.parent
        )  # promote the sibling into the parent's place
        sponsor = sibling.rightmost
        _renew_path(self.leaves[sponsor])
        return sponsor

    def _replace(self, old: _Node, new: _Node, above: _Node | None) -> None:
        """Puts new where old was: under above, or at the root if above is None."""
        new.parent = above
        if above is None:
            self.root = new
        elif above.left is old:
            above.left = new
        else:
            above.right = new


@dataclass(frozen=True, slots=True)
class _Joining:
    """What a joiner is told about its place before it has the tree.

    When the sponsor's message arrives, the joiner checks that the leaf and parent have
    the given ids, that the leaf is the right child of the parent, and that the sender
    is the rightmost member under the joiner's sibling."""

    leaf: _Node  # its own leaf, whose bk it fills in when it publishes
    parent: KeyRef  # the new node that will sit above that leaf
    others: frozenset[MemberId]  # the members already in the group


@dataclass(slots=True)
class _Round:
    """What a member was told about one epoch, and the rekey progress through it. As
    rekey can take several messages, a member must remember which epoch it's waiting
    for, who may send, and whether the root's entry has arrived"""

    epoch: Epoch
    sponsor: MemberId | None = None  # None in the initial group and for a joiner
    joiner: MemberId | None = None  # who else is joining or rejoining, if anyone
    joining: _Joining | None = None  # set only for the joiner itself
    root_seen: bool = False  # True once the root's entry is accepted


@dataclass(slots=True)
class _MemberState:
    """What one member keeps between messages, apart from the secrets in its KeyRing."""

    current: _Round  # replaced at every announcement
    tree: _Tree | None = None  # None while joining and after leaving
    completed: Epoch = Epoch(
        -1
    )  # last epoch it got the group key for, starts at -1 meaning never
    group_key: tuple[KeyRef, bytes] | None = None  # the key from that epoch
    last_leaf: KeyRef | None = None  # its leaf ref when it last left

    @property
    def done(self) -> bool:
        """True once the member has the group key of the current epoch."""
        return self.completed == self.current.epoch


class TGDH(RekeyScheme):
    name = "tgdh"
    supports_batch = False
    supported_faults = frozenset(
        {Fault.NONE, Fault.NO_SPONSOR_REFRESH, Fault.STALE_KEY_REUSE}
    )

    @property
    def _width(self) -> int:
        """How many bytes the modulus p takes, the size of every secret and bk."""
        return (self.config.dh.p.bit_length() + 7) // 8

    def __init__(self, config: SchemeConfig) -> None:
        """Sets up a scheme that has no group yet."""
        super().__init__(
            config
        )  # setups randomness, cost counter, key rings and signing keys

        self._tree: _Tree | None = None  # the real tree; its nodes' bk stays None; only
        #                                  the members' trees hold the bks
        self._group_key: tuple[KeyRef, bytes] | None = None  # the real current one
        self._states: dict[MemberId, _MemberState] = {}  # kept after a member leaves
        self._sponsor: MemberId | None = None  # of the last batch; None after init
        self._changed: frozenset[KeyRef] = frozenset()  # rekeyed by the last batch

    def _new_ref(self) -> KeyRef:
        """The ref of a new node, at version 0."""
        return KeyRef(self._next_node(), 0)

    def _build(self, members: Sequence[MemberId]) -> _Node:
        """Builds a balanced tree of new nodes, with the members on its leaves from left
        to right in the given order.

        Creates only the structure, no shares or keys exist yet."""
        if len(members) == 1:  # a leaf
            return _Node(self._new_ref(), members[0])
        half = (len(members) + 1) // 2  # the left side takes the extra member
        left = self._build(members[:half])
        right = self._build(members[half:])
        return _branch(self._new_ref(), left, right)  # create parent

    def _to_bytes(self, value: int) -> bytes:
        """A secret or blinded key as bytes, as wide as the modulus p."""
        return int_to_key(value, self._width)

    def _set_share(
        self, member: MemberId, ref: KeyRef, reuse: KeyRef | None = None
    ) -> None:
        """Stores a leaf share in member's ring under ref: a new random one or, to
        inject a fault, the one it already holds under reuse."""
        ring = self.keyring(member)
        if reuse is None:  # draws random number
            share: bytes | None = self._to_bytes(self.keys.exponent(self.config.dh.q))
        else:  # reads the value already stored under old ref
            share = ring.get(reuse)  # one value sits under two refs, verifier reports
        assert share is not None
        ring.learn(ref, share, self.epoch)

    def _blind(self, member: MemberId, node: _Node) -> bytes:
        """Returns node's blinded key, first having member compute it from the node's
        secret if it isn't there yet."""
        if node.bk is None:
            secret = self.keyring(member).get(
                node.ref
            )  # if _climb hasn't reached a node yet, get returns None
            assert secret is not None
            dh = self.config.dh
            value = self._modexp(member, dh.alpha, key_to_int(secret), dh.p)
            node.bk = self._to_bytes(value)
        return node.bk

    def _climb(self, member: MemberId, state: _MemberState) -> list[KeyRef]:
        """Computes secrets up member's path for as far as its blinded keys allow, and
        stores them in its KeyRing. Returns the refs of the new ones."""
        assert state.tree is not None  # check that the member has a tree to climb
        ring = self.keyring(member)
        learned: list[KeyRef] = []
        # Walks the path in pairs: (leaf, parent), then (parent, grandparent), and so
        # on. Child is the secret we have, parent is the one we're computing
        for child, parent in pairwise(_path(state.tree.leaves[member])):
            if ring.get(parent.ref) is not None:
                continue  # same ref, so the secret it already has is still right
            secret, bk = ring.get(child.ref), _sibling(child).bk
            if secret is None or bk is None:
                # if we don't have the secret or the sibling's blinded key, we can't
                # compute the parent or anythign higher up
                break
            value = self._modexp(
                member, key_to_int(bk), key_to_int(secret), self.config.dh.p
            )
            ring.learn(parent.ref, self._to_bytes(value), state.current.epoch)
            learned.append(parent.ref)
        return learned

    def _finish(self, member: MemberId, state: _MemberState) -> bool:
        """Completes the epoch for member if it has both the root's entry and the root
        secret, saving the group key. Returns True if it did."""
        assert state.tree is not None
        ref = state.tree.root.ref
        secret = self.keyring(member).get(ref)
        if secret is None or not state.current.root_seen:
            return False
        state.group_key = (ref, derive_group_key(key_to_int(secret)))
        state.completed = state.current.epoch
        return True

    def _announce_init(self) -> None:
        """Gives every member of the initial group its own copy of the tree."""
        assert self._tree is not None
        for member in self._tree.leaves:
            current = _Round(self.epoch)  # no sponsor: this is the initial group
            self._states[member] = _MemberState(current, self._tree.copy())

    def _announce_join(
        self, joiner: MemberId, leaf_ref: KeyRef, parent_ref: KeyRef
    ) -> None:
        """Tells members about a join or rejoin, after the real tree has changed.
        Existing members reshape their trees and the joiner is told its place."""
        assert self._tree is not None
        others = frozenset(self._tree.leaves) - {joiner}
        # Everyone adds the joiner's leaf and works out the sponsor themselves
        for member in others:
            state = self._states[member]
            assert state.tree is not None  # from init, or from when it joined
            # Add the joiner's leaf to their personal copy of the tree, get the sponsor,
            # and renew its path.
            sponsor = state.tree.add(joiner, leaf_ref, parent_ref)
            # update what they know about the current round
            state.current = _Round(self.epoch, sponsor, joiner)
        # The joiner gets only a lone leaf and what it needs to check the sponsor's
        # message: the new parent's id, and the others to check the leaf owners against
        joining = _Joining(_Node(leaf_ref, joiner), parent_ref, others)
        current = _Round(self.epoch, joining=joining)
        # a rejoining member already has a state, and keeps the rest of it
        self._states.setdefault(joiner, _MemberState(current)).current = current

    def _announce_leave(self, leaver: MemberId) -> None:
        """Tells members about a leave, after the real tree has changed. Remaining
        members reshape their trees and the leaver's tree is dropped."""
        assert self._tree is not None
        for member in self._tree.leaves:
            state = self._states[member]
            assert state.tree is not None
            sponsor = state.tree.remove(leaver)
            state.current = _Round(self.epoch, sponsor)
        gone = self._states[leaver]
        assert gone.tree is not None
        # Record the leaver's last leaf ref, then drop its tree. Only STALE_KEY_REUSE
        # reads the ref, to find the last share. The tree is no longer usable.
        gone.last_leaf = gone.tree.leaves[leaver].ref
        gone.tree = None
        gone.current = _Round(self.epoch)

    def _entry(self, sender: MemberId, node: _Node, is_root: bool) -> BlindedKey:
        """Describes node as sender publishes it. The root goes without a blinded
        key."""
        bk = b"" if is_root else self._blind(sender, node)
        return BlindedKey(node.ref, bk, _child_refs(node), node.member)

    def _publish(self, sender: MemberId, nodes: Sequence[_Node]) -> RekeyMessage:
        """Has sender broadcast a signed message with an entry for each of nodes,
        delivers it to the other members and returns it."""
        assert self._tree is not None
        state = self._states[sender]
        root = None  # stays None for a joiner, which has no tree yet
        if state.tree is not None:
            root = state.tree.root
            self._climb(sender, state)  # it needs a node's secret to blind it
        entries = tuple(self._entry(sender, node, node is root) for node in nodes)
        message = self._signed(RekeyMessage(self.epoch, sender, blinded=entries))
        if root is not None and root in nodes:
            # The sender is publishing the root's entry, so it counts as having seen it
            state.current.root_seen = True
            self._finish(sender, state)
        for member in self._tree.leaves:
            if member != sender:
                self.deliver(member, message)
        return message

    def _allowed_nodes(self, state: _MemberState, sender: MemberId) -> list[_Node]:
        """The nodes of the member's tree that sender may publish in this epoch, which
        is none if no message is expected from sender.

        Checks the sender and its permissions together and seraches the whole tree only
        when a whole tree is expected.

        Rules:
        - On the initial group, any member may send the nodes it's rightmost under.
        - On a leave, only the sponsor may send its path.
        - On a join, the sponsor may send the whole tree, and the joiner may send its
        leaf."""
        tree, current = state.tree, state.current
        assert tree is not None
        leaf = tree.leaves.get(sender)
        if leaf is None:
            return []
        if current.sponsor is None:  # the initial group
            return [
                node for node in _path(leaf) if node.rightmost == sender
            ]  # rightmost nodes only
        if sender == current.sponsor:
            if current.joiner is None:  # a leave
                return _path(leaf)  # sponsor's path
            return list(_nodes(tree.root))  # sponsor's whole tree
        return [leaf] if sender == current.joiner else []  # joiner's leaf only

    def _bk_ok(self, bk: bytes, is_root: bool) -> bool:
        """True if bk is acceptable: empty on the root, and anywhere else as wide as p
        with 1 < bk < p - 1. The values left out give predictable secrets."""
        if is_root:
            return bk == b""
        return len(bk) == self._width and 1 < key_to_int(bk) < self.config.dh.p - 1

    def _match(
        self, state: _MemberState, sender: MemberId, entries: Sequence[BlindedKey]
    ) -> list[tuple[_Node, BlindedKey]] | None:
        """Pairs each entry with the node it describes in the member's tree. Returns
        None if there are no entries or any of them is unacceptable. Changes nothing in
        case of a mismatch, so the member can reject the message without losing its
        state."""
        assert state.tree is not None
        allowed = {node.ref: node for node in self._allowed_nodes(state, sender)}
        matches: list[tuple[_Node, BlindedKey]] = []
        for entry in entries:
            # popping rejects a repeated node because it removes it from allowed
            node = allowed.pop(entry.node, None)
            if node is None:
                return None
            # Does the sender see the same tree shape as the receiver?
            if (entry.children, entry.member) != (_child_refs(node), node.member):
                return None
            # Is the blinded key acceptable?
            if not self._bk_ok(entry.bk, node is state.tree.root):
                return None
            # Does it contradict the value the receiver already has?
            if node.bk is not None and node.bk != entry.bk:
                return None
            matches.append((node, entry))
        return matches or None

    def _match_joiner(
        self,
        member: MemberId,
        joining: _Joining,
        sender: MemberId,
        entries: Sequence[BlindedKey],
    ) -> tuple[_Tree, list[tuple[_Node, BlindedKey]]] | None:
        """Checks the tree a joiner receives against what it was told. Returns that tree
        and each entry paired with its node, or None. Changes nothing."""
        tree = _read_tree(entries)
        if tree is None:
            return None
        # Checks owners are the others plus itself. It stops a stranger or a missing or
        # repeated member.
        owners = [entry.member for entry in entries if entry.member is not None]
        if sorted(owners) != sorted(joining.others | {member}):
            return None

        # Checks it's a right child to stop a wrongly placed leaf
        leaf = tree.leaves[member]
        parent = leaf.parent
        if parent is None or parent.right is not leaf:
            return None

        # The leaf and parent ids agree with the announcement
        if (leaf.ref, parent.ref) != (joining.leaf.ref, joining.parent):
            return None

        # Check the sender is the righmost leaf under the joiner's sibling, to stop a
        # wrong sponsor.
        if _sibling(leaf).rightmost != sender:
            return None

        # Checks the blinded keys are acceptable
        nodes = {node.ref: node for node in _nodes(tree.root)}
        matches = [(nodes[entry.node], entry) for entry in entries]
        for node, entry in matches:
            if not self._bk_ok(entry.bk, node is tree.root):
                return None
            # and the leaf's key is the one the joiner sent so the tree is not built on
            # a different value
            if node is leaf and entry.bk != joining.leaf.bk:
                return None  # not the value the joiner sent
        return tree, matches

    def _store(
        self, state: _MemberState, matches: list[tuple[_Node, BlindedKey]]
    ) -> bool:
        """Saves what an accepted message says. Returns True if any of it is new."""
        assert state.tree is not None
        new = False
        for node, entry in matches:
            node.ref = entry.node  # an equal ref, but one object shared by all members
            if node is state.tree.root:
                # for root: set root_seen so _finish can proceed
                new = new or not state.current.root_seen
                state.current.root_seen = True
            else:
                # for other: savs bk which _climb will use
                new = new or node.bk is None
                node.bk = entry.bk
        return new

    def _publish_joiner(self, event: Event) -> RekeyMessage:
        """Gives a joiner or rejoiner its leaf share and has it publish its leaf."""
        state = self._states[event.member]
        joining = state.current.joining
        assert joining is not None
        reuse = None
        stale = self.config.fault is Fault.STALE_KEY_REUSE
        if stale and event.kind is EventKind.REJOIN:
            # A rejoiner normally gets a new share. To test STALE_KEY_REUSE, its new
            # leaf gets the last share it held.
            reuse = state.last_leaf
        self._set_share(event.member, joining.leaf.ref, reuse)
        return self._publish(event.member, [joining.leaf])

    def _publish_sponsor(self, sponsor: MemberId, leaving: bool) -> RekeyMessage:
        """Refreshes the sponsor's share and has it publish its path after a leave, or
        the whole tree after a join."""
        tree = self._states[sponsor].tree
        assert tree is not None
        leaf = tree.leaves[sponsor]
        reuse = None
        if self.config.fault is Fault.NO_SPONSOR_REFRESH:
            # Normally the sponsor draws a new share, but to test NO_SPONSOR_REFRESH it
            # reuses the one it already holds (as the announcement already bumped the
            # version, we take the previous one).
            reuse = KeyRef(leaf.ref.node, leaf.ref.version - 1)  # its previous ref
        self._set_share(sponsor, leaf.ref, reuse)
        nodes = _path(leaf) if leaving else list(_nodes(tree.root))
        return self._publish(sponsor, nodes)

    def _init(self, batch: Batch) -> Sequence[RekeyMessage]:
        """Builds the initial tree, gives every member a share and has them publish
        from left to right."""
        members = [event.member for event in batch.events]
        self._tree = _Tree(self._build(members))
        self._announce_init()  # share copy of the tree
        for member in members:
            self._set_share(member, self._tree.leaves[member].ref)
        messages: list[RekeyMessage] = []
        # From left to right, each member publishes the nodes where it is the
        # rightmost leaf, and _publish delivers them to the others. The root's entry is
        # sent last, which lets everyone finish the epoch.
        for member in members:
            tree = self._states[member].tree
            assert tree is not None
            # Gets the path from the member's leaf to the root and for each node on that
            # path, if the member is the rightmost leaf under it, it publishes it.
            path = _path(tree.leaves[member])
            nodes = [node for node in path if node.rightmost == member]
            messages.append(self._publish(member, nodes))
        # the member who sent the root's entry
        self._group_key = self._states[self._tree.root.rightmost].group_key
        # Mark every node as new
        self._changed = frozenset(node.ref for node in _nodes(self._tree.root))
        return messages

    def _apply(self, batch: Batch) -> Sequence[RekeyMessage]:
        """Rekeys for one event: changes the real tree, tells the members, then has the
        joiner, if there is one, and the sponsor publish."""
        (event,) = batch.events  # unpacks single event as TGDH doesn't support batching
        assert self._tree is not None
        leaving = event.kind is EventKind.LEAVE
        messages: list[RekeyMessage] = []
        if leaving:
            sponsor = self._tree.remove(event.member)
            self._announce_leave(event.member)
        else:
            leaf_ref, parent_ref = self._new_ref(), self._new_ref()
            sponsor = self._tree.add(event.member, leaf_ref, parent_ref)
            self._announce_join(event.member, leaf_ref, parent_ref)
            messages.append(self._publish_joiner(event))
        messages.append(self._publish_sponsor(sponsor, leaving))
        # The real group key is taken from the sponsor, though, if it computed the wrong
        # one, the others will disagree and the verifier would report it
        self._group_key = self._states[sponsor].group_key
        # A rekey changes the sponsor's path, and if it's a join, the joiner's leaf
        self._sponsor = sponsor
        changed = {node.ref for node in _path(self._tree.leaves[sponsor])}
        if not leaving:
            changed.add(self._tree.leaves[event.member].ref)
        self._changed = frozenset(changed)
        return messages

    def members(self) -> frozenset[MemberId]:
        """Who is in the real tree; empty before init()."""
        return frozenset(self._tree.leaves) if self._tree is not None else frozenset()

    def group_key(self) -> tuple[KeyRef, bytes]:
        """The root's ref and the group key of the last batch."""
        assert self._group_key is not None
        return self._group_key

    def height(self) -> int:
        """The height of the real tree."""
        assert self._tree is not None
        return self._tree.root.height

    def member_group_key(self, member: MemberId) -> tuple[KeyRef, bytes] | None:
        """The last group key member computed, which is old if it has left or missed
        an update. None if it never computed one."""
        state = self._states.get(member)
        return state.group_key if state is not None else None

    def deliver(self, member: MemberId, msg: RekeyMessage) -> DeliveryResult:
        """Has member check msg and, only if all of it is acceptable, store its blinded
        keys and compute what it can."""
        rejected = DeliveryResult(False, ())
        state = self._states.get(member)
        if state is None or state.done:
            return rejected
        if (
            msg.epoch != state.current.epoch
            or msg.recipient not in (None, member)
            or msg.sender is None
            or msg.wraps
        ):
            return rejected

        # has a tree -> initial or existing member, check the tree it receives against
        # what it has.
        if state.tree is not None:
            tree, matches = state.tree, self._match(state, msg.sender, msg.blinded)
        # no tree, has joining -> joiner, check the tree it receives against what it was
        # told
        elif state.current.joining is not None:
            joining = state.current.joining
            checked = self._match_joiner(member, joining, msg.sender, msg.blinded)
            if checked is None:
                return rejected
            tree, matches = checked
        # no tree, no joining -> a former member, which has nothing to check the message
        # against
        else:
            return rejected  # a former member has nothing to check it against

        # Get the pairs and verify the signature
        if matches is None or not self._signature_ok(msg):
            return rejected
        if state.tree is None:  # the joiner keeps the tree only now that all passed
            state.tree = tree
            state.current.sponsor = msg.sender
        new = self._store(state, matches)  # save bk and set root_seen
        learned = self._climb(member, state)  # computes secrets up the path
        finished = self._finish(member, state)  # derive the group key
        # true if the steps did something new or the member completed the epoch, and the
        # refs of the new secrets
        return DeliveryResult(new or bool(learned) or finished, tuple(learned))

    def snapshot(self, viewer: MemberId | None = None) -> Snapshot:
        """The current tree for the UI, with keys shown only as fingerprints. With a
        viewer, marks the secrets it holds and the nodes on its co-path."""
        assert self._tree is not None
        root = self._tree.root
        # whoever sent the root's entry has every blinded key; member ids start at 1
        source = self._states[self._sponsor or root.rightmost].tree
        assert source is not None
        # The real tree has no secrets, so they're read from a member's copy of the tree
        # that can be either the sponsor or, after init, the rightmost member's
        bks = {node.ref: node.bk for node in _nodes(source.root)}
        ring = None if viewer is None else self.keyring(viewer)
        copath: set[KeyRef] = set()
        if viewer is not None and viewer in self._tree.leaves:
            path = _path(self._tree.leaves[viewer])
            copath = {_sibling(node).ref for node in path[:-1]}

        nodes = list(_nodes(root))
        sizes: dict[KeyRef, int] = {}
        for node in reversed(nodes):  # children before their parent
            sizes[node.ref] = sum(sizes[ref] for ref in _child_refs(node)) or 1

        views: list[NodeSnapshot] = []
        for node in nodes:
            # the real tree has no secrets, so ask a member under the node
            secret = self.keyring(node.rightmost).get(node.ref)
            bk = bks[node.ref]
            views.append(
                NodeSnapshot(
                    id=node.ref.node,
                    parent=None if node.parent is None else node.parent.ref.node,
                    children=tuple(ref.node for ref in _child_refs(node)),
                    member=node.member,
                    size=sizes[node.ref],
                    version=node.ref.version,
                    key_fp="" if secret is None else _fingerprint(secret),
                    bk_fp=None if bk is None else _fingerprint(bk),
                    changed=node.ref in self._changed,
                    held=ring is not None and ring.get(node.ref) is not None,
                    on_copath=node.ref in copath,
                    is_sponsor=node.member is not None and node.member == self._sponsor,
                )
            )
        return Snapshot(
            scheme=self.name,
            epoch=self.epoch,
            root=root.ref.node,
            nodes=tuple(views),
            viewer=viewer,
            last_event=self.last_event,
        )
