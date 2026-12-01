"""Who can read what. Every answer is verifier.closure() followed by
verifier.can_read(), run on a frozen copy of the session."""

import threading
from collections.abc import Sequence
from dataclasses import dataclass

from scalable_group_rekeying.types import DataMessage, Epoch, MemberId
from scalable_group_rekeying.verifier import can_read, closure
from ui.session import ApiError, Frozen, Json, UiMessage

CACHE_SIZE = 4096


@dataclass(frozen=True, slots=True)
class Spec:
    """A perspective: whose knowledge a question is asked about.

    text is what the browser sends: a member id, "all", "eve" (an eavesdropper),
    "epoch:3" (an eavesdropper given the group key of epoch 3) or "pool:2,5" (former
    members who share their keys)."""

    text: str
    kind: str  # "member" | "all" | "eve" | "epoch" | "pool"
    members: tuple[MemberId, ...] = ()
    epoch: int = 0

    def title(self, frozen: Frozen) -> str:
        names = ", ".join(f"u{m}" for m in self.members)
        match self.kind:
            case "member":
                current = self.members[0] in frozen.records[-1].members
                return f"{names} ({'current' if current else 'former'} member)"
            case "all":
                return "all-knowing view"
            case "eve":
                return "eavesdropper"
            case "epoch":
                return f"eavesdropper given the group key of epoch {self.epoch}"
            case _:
                return f"pooled keys of former members {names}"


def parse_spec(text: str, frozen: Frozen) -> Spec:
    """Validates a perspective against the group."""

    def member(value: str) -> MemberId:
        if not (value.isascii() and value.isdigit() and len(value) <= 9):
            raise ApiError(f"unknown perspective {text!r}")
        found = MemberId(int(value))
        if found not in frozen.rings:
            raise ApiError(f"u{found} has never been a member")
        return found

    if text in ("all", "eve"):
        return Spec(text, text)
    kind, separator, value = text.partition(":")
    if not separator:
        who = member(text)
        return Spec(str(who), "member", (who,))
    if kind == "epoch":
        if not (value.isascii() and value.isdigit() and len(value) <= 9):
            raise ApiError("epoch: needs an epoch number")
        epoch = int(value)
        if epoch > frozen.epoch:
            raise ApiError(f"there is no epoch {epoch}")
        return Spec(f"epoch:{epoch}", "epoch", epoch=epoch)
    if kind == "pool" and value:
        pool = tuple(sorted({member(v) for v in value.split(",")}))
        current = sorted(set(pool) & frozen.records[-1].members)
        if current:
            raise ApiError(f"u{current[0]} is a current member; pool former members")
        return Spec("pool:" + ",".join(map(str, pool)), "pool", pool)
    raise ApiError(f"unknown perspective {text!r}")


def known_values(spec: Spec, frozen: Frozen, upto: int) -> list[bytes]:
    """What the perspective was given, by the end of epoch upto: for a member, every
    key in its ring's history."""
    if spec.kind == "eve":
        return []
    if spec.kind == "epoch":
        return [frozen.records[spec.epoch].group_key]
    owners = tuple(frozen.rings) if spec.kind == "all" else spec.members
    values = [
        held.key
        for m in owners
        for held in frozen.rings[m].history
        if held.epoch <= upto
    ]
    if spec.kind == "all":
        values += [r.group_key for r in frozen.records[: upto + 1]]
    return values


class Access:
    """Computes closures on demand, one at a time, and keeps them per epoch."""

    def __init__(self) -> None:
        self._cache: dict[tuple[int, str, int], frozenset[bytes]] = {}
        self._lock = threading.Lock()

    def closure(
        self, spec: Spec, frozen: Frozen, upto: int | None = None
    ) -> frozenset[bytes]:
        """Everything the perspective can compute from what it knew and saw by the end
        of epoch upto (default: now). The all-knowing view already has everything."""
        limit = frozen.epoch if upto is None else upto
        if spec.kind == "all":
            return frozenset(known_values(spec, frozen, limit))
        key = (frozen.session, spec.text, limit)
        with self._lock:
            found = self._cache.get(key)
            if found is None:
                known = known_values(spec, frozen, limit)
                found = closure(known, frozen.transcript(limit), frozen.dh)
                if len(self._cache) >= CACHE_SIZE:
                    del self._cache[next(iter(self._cache))]
                self._cache[key] = found
        return found

    def readable_epochs(self, spec: Spec, frozen: Frozen) -> list[Json]:
        """For each epoch: was the perspective a member, and can it read the probe.
        A pool counts as a member where any one of it was, as in the collusion
        game."""
        keys = self.closure(spec, frozen)
        probes = {data.epoch: data for data in frozen.probes}
        return [
            {
                "epoch": record.epoch,
                "member": not record.members.isdisjoint(spec.members),
                "readable": can_read(keys, probes[record.epoch]),
            }
            for record in frozen.records
        ]

    def readable_messages(
        self, spec: Spec, frozen: Frozen, messages: Sequence[UiMessage]
    ) -> list[Json]:
        """For each UI message: can the perspective read it now, and could it when the
        message was sent."""
        now = self.closure(spec, frozen)
        rows = []
        for message in messages:
            if message.epoch > frozen.epoch:
                continue
            data = DataMessage(Epoch(message.epoch), message.blob)
            then = self.closure(spec, frozen, message.epoch)
            members = frozen.records[message.epoch].members
            rows.append(
                {
                    "id": message.id,
                    "readable": can_read(now, data),
                    "readable_at_send": can_read(then, data),
                    "member_at_send": not members.isdisjoint(spec.members),
                    "queued_leaver": not set(message.queued_leavers).isdisjoint(
                        spec.members
                    ),
                }
            )
        return rows
