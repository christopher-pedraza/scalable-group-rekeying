"""Runs one operation of the core and records who did what, in order."""

from collections.abc import Callable
from dataclasses import dataclass

from scalable_group_rekeying.scheme import DeliveryResult, RekeyOutcome, RekeyScheme
from scalable_group_rekeying.types import (
    KeyRef,
    MemberId,
    RekeyMessage,
    Snapshot,
)


@dataclass(frozen=True)
class Delivery:
    member: MemberId
    message: RekeyMessage
    accepted: bool
    learned: tuple[KeyRef, ...]


@dataclass(frozen=True)
class Trace:
    before: Snapshot | None
    after: Snapshot
    outcome: RekeyOutcome
    deliveries: list[Delivery]
    # TGDH: the secrets each sender computed or drew just before signing its message
    prepared: dict[int, tuple[KeyRef, ...]]  # index in outcome.messages

    def learned(self, message: RekeyMessage) -> dict[int, tuple[KeyRef, ...]]:
        """Who learned which keys from message."""
        return {
            d.member: d.learned
            for d in self.deliveries
            if d.message is message and d.learned
        }


def traced(scheme: RekeyScheme, run: Callable[[], RekeyOutcome]) -> Trace:
    """Calls run, which must init or rekey scheme, and records every delivery. The
    scheme behaves exactly as usual: the two hooks only look."""
    before = scheme.snapshot() if scheme.epoch >= 0 else None
    deliveries: list[Delivery] = []
    signed: list[tuple[KeyRef, ...]] = []
    seen: dict[MemberId, int] = {}
    deliver, sign = scheme.deliver, scheme._signed

    def spy_deliver(member: MemberId, msg: RekeyMessage) -> DeliveryResult:
        result = deliver(member, msg)
        deliveries.append(Delivery(member, msg, result.accepted, result.learned))
        seen[member] = len(scheme.keyring(member).history)
        return result

    def spy_sign(msg: RekeyMessage) -> RekeyMessage:
        if msg.sender is not None:
            history = scheme.keyring(msg.sender).history
            start = seen.get(msg.sender, lengths.get(msg.sender, 0))
            signed.append(tuple(a.ref for a in history[start:]))
        return sign(msg)

    lengths = {m: len(r.history) for m, r in scheme._rings.items()}
    scheme.deliver = spy_deliver  # type: ignore[method-assign]
    scheme._signed = spy_sign  # type: ignore[method-assign]
    try:
        outcome = run()
    finally:
        del scheme.deliver, scheme._signed
    return Trace(
        before, scheme.snapshot(), outcome, deliveries, dict(enumerate(signed))
    )
