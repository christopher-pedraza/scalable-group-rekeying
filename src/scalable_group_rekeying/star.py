# @Zeyad

"""Star: the naive, centralized baseline, and the design decisions behind it.

KEYS
A trusted controller creates every key. Each member shares one individual key (KEK) with
the controller, on its own leaf, and all members share the group key (TEK) on the root.
Every member holds exactly two current keys: its KEK and the TEK.

         root: TEK (node r, version v)
        /       |        \\
     leaf      leaf      leaf        <- one KEK per member
     (u1)      (u2)      (u3)

- The root keeps its node id for the life of the group. Every rekey bumps its version
  and draws fresh bytes from self.keys, never derived from the old TEK.
- A KEK never changes. It is handed over at registration (an authenticated key exchange
  that is not modelled), so it is learned directly, not through a message.

MEMBERSHIP CHANGES
- Join and rejoin: the member gets a new leaf, with a new node id and a new KEK. A
  rejoiner's KEK from an earlier stint is never used again, so nothing it held before
  becomes useful.
- Leave: the member's leaf is removed.
- One batch is one rekey: one new TEK, however many events it holds.

MESSAGES
Group-oriented rekeying, as in Wong et al. Every message is sent by the controller
(sender None) and signed.
- Joins only: one multicast with the new TEK wrapped under the old TEK, which everyone
  already in the group holds. Cost: 1 + joiners wraps.
- Any leave: the leaver holds the old TEK, so it can't be used. One multicast holds the
  new TEK wrapped under the KEK of each member who stayed. Cost: one wrap per member
  after the batch (n - 1 for a single leave), all in one message.
- Each joiner or rejoiner also gets one unicast, the new TEK under its own KEK. It never
  sees the old TEK, which gives backward secrecy.

ACCEPTING A MESSAGE
On top of the contract of RekeyScheme.deliver:
- Only the controller may rekey, so any other sender is rejected.
- A member opens every wrap whose wrapper key is anywhere in its ring, old keys
  included. It doesn't restrict itself to its current TEK and KEK; the signature is what
  stops someone who holds an old TEK from pushing a fake key (see THREAT MODEL).
- A member completes an epoch when it learns a newer version of the root.

MEMBER STATE
Kept per member, outside the controller's tables: the ref of the newest group key it
learned and the epoch it learned it in. The keys themselves live only in its KeyRing.

FAULTS
Supported: NONE, STALE_KEY_REUSE and WRAP_UNDER_DEPARTED. SKIP_ANCESTOR and
NO_SPONSOR_REFRESH need a deeper tree or a sponsor, which Star doesn't have.
- STALE_KEY_REUSE: the new TEK keeps the old bytes, but its version is still bumped, so
  the group looks rekeyed. A leaver keeps reading and a joiner reads the past: the
  verifier reports KEY_REUSE and SECRECY. It must compare key bytes, not refs.
- WRAP_UNDER_DEPARTED: after a leave, the new TEK is still wrapped under the old one,
  which the leaver holds. The verifier reports SECRECY from the first leave.

THREAT MODEL AND EXPERIMENTS
- The controller is trusted and never compromised. Whoever holds its tables and signing
  key can read and forge everything.
- Experiment 6: every member holds the TEK, and members keep old TEKs. Without
  signatures, a current member (or a former one, through an old TEK) can wrap a fake
  key that others accept.
- Experiment 7: a join wraps the new TEK under the old one, so a leaked TEK also reads
  every later epoch up to the next leave. That is the price of the cheap join.
"""

from collections.abc import Sequence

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


class Star(RekeyScheme):
    name = "star"
    supports_batch = True
    supported_faults = frozenset(
        {Fault.NONE, Fault.STALE_KEY_REUSE, Fault.WRAP_UNDER_DEPARTED}
    )

    def __init__(self, config: SchemeConfig) -> None:
        """Sets up a scheme that has no group yet."""
        super().__init__(
            config
        )  # setups randomness, cost counter, key rings and signing keys

        # controller side, secret
        self._root: int | None = None  # node id of the TEK, fixed for the group's life
        self._group_key: tuple[KeyRef, bytes] | None = None  # the real current TEK
        self._leaves: dict[MemberId, tuple[KeyRef, bytes]] = {}  # member -> its KEK
        # member side: what each member stores about itself
        self._member_ref: dict[MemberId, KeyRef] = {}  # newest TEK it learned
        self._completed: dict[MemberId, Epoch] = {}  # the epoch it learned it in
        # for the UI
        self._changed: frozenset[KeyRef] = frozenset()  # rekeyed by the last batch
        self._edges: tuple[WrapEdge, ...] = ()  # wrapper -> payload arrows

    def _add_leaf(self, member: MemberId) -> KeyRef:
        """Gives member a new leaf with a fresh KEK, held by the controller and by
        member, and returns its ref. How member got it is not modelled."""
        ref = KeyRef(self._next_node(), 0)
        kek = self.keys.key()
        self._leaves[member] = (ref, kek)
        self.keyring(member).learn(ref, kek, self.epoch)  # out of band, no message
        return ref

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
        self._edges = tuple(
            WrapEdge(w.wrapper.node, p.node)
            for msg in messages
            for w in msg.wraps
            for p in w.payloads
        )

    def _init(self, batch: Batch) -> Sequence[RekeyMessage]:
        """Creates the TEK and one KEK per member, then sends the TEK wrapped under
        every KEK in one multicast."""
        self._root = self._next_node()
        self._group_key = (KeyRef(self._root, 0), self.keys.key())
        changed = {self._group_key[0]}
        for event in batch.events:
            changed.add(self._add_leaf(event.member))

        wraps = tuple(
            self._wrap(kek_ref, kek, [self._group_key])
            for _, (kek_ref, kek) in sorted(self._leaves.items())
        )
        messages = [self._signed(RekeyMessage(self.epoch, sender=None, wraps=wraps))]
        self._changed = frozenset(changed)
        self._send(messages)
        return messages

    def _apply(self, batch: Batch) -> Sequence[RekeyMessage]:
        """Rekeys once for a batch of joins, rejoins and leaves: updates the leaves,
        draws a new TEK and sends it to the members who stayed, then to each joiner."""
        assert self._root is not None and self._group_key is not None
        old_ref, old_key = self._group_key
        changed: set[KeyRef] = set()

        # Leavers lose their leaf. Joiners and rejoiners get a new one
        leavers = [e.member for e in batch.events if e.kind is EventKind.LEAVE]
        joiners = sorted(
            e.member for e in batch.events if e.kind is not EventKind.LEAVE
        )
        for member in leavers:
            del self._leaves[member]
        for member in joiners:
            changed.add(self._add_leaf(member))

        # New group key. With STALE_KEY_REUSE the bytes stay the same but the version
        # is still bumped, so the group looks rekeyed
        reuse = self.config.fault is Fault.STALE_KEY_REUSE
        new_key = old_key if reuse else self.keys.key()
        self._group_key = (KeyRef(self._root, old_ref.version + 1), new_key)
        changed.add(self._group_key[0])

        # Members who stayed hold the old TEK. If nobody left, one wrap under it reaches
        # all of them. If someone left, they hold it too, so go through each stayer's
        # KEK. WRAP_UNDER_DEPARTED uses the old TEK anyway
        stayers = sorted(m for m in self._leaves if m not in joiners)
        under_old = not leavers or self.config.fault is Fault.WRAP_UNDER_DEPARTED
        wraps: tuple[Wrap, ...]
        # No one left (use old TEK)
        if under_old:
            wraps = (self._wrap(old_ref, old_key, [self._group_key]),)
        # Someone left, use each member's KEK.
        else:
            wraps = tuple(
                self._wrap(*self._leaves[m], [self._group_key]) for m in stayers
            )
        messages = [self._signed(RekeyMessage(self.epoch, sender=None, wraps=wraps))]

        # Each joiner gets the TEK under its own KEK and never sees the old one
        for member in joiners:
            wrap = self._wrap(*self._leaves[member], [self._group_key])
            msg = RekeyMessage(self.epoch, sender=None, recipient=member, wraps=(wrap,))
            messages.append(self._signed(msg))

        self._changed = frozenset(changed)
        self._send(messages)
        return messages

    def members(self) -> frozenset[MemberId]:
        """Who has a leaf; empty before init()."""
        return frozenset(self._leaves)

    def group_key(self) -> tuple[KeyRef, bytes]:
        """The ref and bytes of the current TEK."""
        assert self._group_key is not None
        return self._group_key

    def height(self) -> int:
        """Always 1: every leaf hangs directly from the root."""
        return 1

    def member_group_key(self, member: MemberId) -> tuple[KeyRef, bytes] | None:
        """The newest TEK member learned, read from its own ring. Old if it has left
        or missed an update. None if it never got one."""
        ref = self._member_ref.get(member)
        if ref is None:
            return None
        key = self.keyring(member).get(ref)
        return None if key is None else (ref, key)

    def deliver(self, member: MemberId, msg: RekeyMessage) -> DeliveryResult:
        """Has member check msg and open every wrap it can, using only its own ring and
        the newest epoch it completed. Used for honest members and adversaries."""
        rejected = DeliveryResult(False, ())
        ring = self._rings.get(member)
        if (
            ring is None  # never joined, so it has no keys at all
            or msg.recipient not in (None, member)
            or msg.sender is not None  # only the controller rekeys in Star
            or msg.epoch <= self._completed.get(member, Epoch(-1))  # old or replayed
            or not self._signature_ok(msg)
        ):
            return rejected

        # Open every wrap whose wrapper key member holds. A key learned from one wrap
        # could open another, so repeat until nothing new opens. Each wrap is tried once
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
        current = self._member_ref.get(member)
        for ref in learned:
            if ref.node == self._root and (current is None or ref > current):
                current = ref
                self._member_ref[member] = ref
                self._completed[member] = msg.epoch

        return DeliveryResult(True, tuple(learned)) if learned else rejected

    def snapshot(self, viewer: MemberId | None = None) -> Snapshot:
        """The star at the current epoch for the UI, with keys shown only as
        fingerprints. With a viewer, marks the keys it holds."""
        assert self._root is not None and self._group_key is not None
        group_ref, group_key = self._group_key
        ring = self._rings.get(viewer) if viewer is not None else None

        def held(ref: KeyRef) -> bool:
            return ring is not None and ring.get(ref) is not None

        leaves = sorted(self._leaves.items())
        nodes = [
            NodeSnapshot(
                id=self._root,
                parent=None,
                children=tuple(ref.node for _, (ref, _) in leaves),
                member=None,
                size=len(leaves),
                version=group_ref.version,
                key_fp=fingerprint(group_key),
                changed=group_ref in self._changed,
                held=held(group_ref),
            )
        ]
        for member, (ref, kek) in leaves:
            nodes.append(
                NodeSnapshot(
                    id=ref.node,
                    parent=self._root,
                    children=(),
                    member=member,
                    size=1,
                    version=ref.version,
                    key_fp=fingerprint(kek),
                    changed=ref in self._changed,
                    held=held(ref),
                )
            )
        return Snapshot(
            scheme=self.name,
            epoch=self.epoch,
            root=self._root,
            nodes=tuple(nodes),
            viewer=viewer,
            last_event=self.last_event,
            wrap_edges=self._edges,
        )
