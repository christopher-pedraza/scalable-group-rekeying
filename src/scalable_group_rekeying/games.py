# @Chris
"""Attack games. Each one reports whether the adversary won."""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace

from scalable_group_rekeying.crypto import (
    KeySource,
    int_to_key,
    message_bytes,
    sign,
    wrap,
    wrap_context,
)
from scalable_group_rekeying.scheme import DeliveryResult, RekeyScheme
from scalable_group_rekeying.types import (
    DHParams,
    Epoch,
    EpochRecord,
    KeyRef,
    KeyRing,
    MemberId,
    RekeyMessage,
    Transcript,
)
from scalable_group_rekeying.verifier import can_read, closure


@dataclass(frozen=True, slots=True)
class GameResult:
    name: str
    adversary_won: bool
    epochs_broken: tuple[Epoch, ...]
    detail: str


def _readable(
    keys: frozenset[bytes], transcript: Transcript, records: Sequence[EpochRecord]
) -> tuple[Epoch, ...]:
    """The epochs among records whose probe message one of the keys opens."""
    probes = {data.epoch: data for data in transcript.data}
    return tuple(r.epoch for r in records if can_read(keys, probes[r.epoch]))


def collusion(
    coalition: Sequence[KeyRing],
    transcript: Transcript,
    epochs: Sequence[EpochRecord],
    dh: DHParams,
) -> GameResult:
    """Experiment 5: former members pool their keys.

    They win if together they can read an epoch in which none of them was a member.
    Raises ValueError if there is no such epoch to attack."""
    colluders = {ring.member for ring in coalition}
    # Find epochs none of the colluders were in
    targets = [r for r in epochs if colluders.isdisjoint(r.members)]
    if not colluders or not targets:
        raise ValueError("needs a coalition and an epoch none of them was in")

    # every key any of them ever held
    pooled = (held.key for ring in coalition for held in ring.history)
    # try to unlock using the combined secrets of the colluders
    broken = _readable(closure(pooled, transcript, dh), transcript, targets)

    names = ", ".join(f"u{m}" for m in sorted(colluders))
    detail = f"{names} read {len(broken)} of {len(targets)} epochs none of them was in"
    return GameResult("collusion", bool(broken), broken, detail)


def _unused_id(scheme: RekeyScheme) -> MemberId:
    """An id above every current member's that has never joined."""
    candidate = MemberId(max(scheme.members()) + 1)
    while True:
        try:
            scheme.keyring(candidate)
        except KeyError:
            # keyring raises KeyError only for someone who never joined, so that error
            # means the id is free
            return candidate
        candidate = MemberId(candidate + 1)


def _tamper(
    scheme: RekeyScheme,
    attacker: MemberId,
    msg: RekeyMessage,
    known: set[KeyRef],
    rng: KeySource,
) -> RekeyMessage | None:
    """A copy of msg, unsigned, that carries the attacker's keys in place of the real
    ones. None if the attacker can't replace anything."""
    ring = scheme.keyring(attacker)
    wraps = []
    for w in msg.wraps:
        key = ring.get(w.wrapper)
        if key is None:
            continue
        # Where the attacker holds the wrapping key, it encrypts its own keys under it,
        # with the same refs and epoch. A recipient holding that key can open the wrap,
        # so only the signature protects against an insider.
        payload = b"".join(rng.key() for _ in w.payloads)
        context = wrap_context(w.wrapper, w.payloads, msg.epoch)
        wraps.append(replace(w, blob=wrap(key, payload, context, rng.nonce())))

    dh = scheme.config.dh
    blinded = []
    swapped = False
    for entry in msg.blinded:
        # Skip the refs the victim has already seen
        if entry.bk and entry.node not in known:
            # Swaps in alpha^z mod p for a random z, a value that passes the range and
            # width checks
            fake = pow(dh.alpha, rng.exponent(dh.q), dh.p)
            entry = replace(entry, bk=int_to_key(fake, len(entry.bk)))
            swapped = True
        blinded.append(entry)

    if not wraps and not swapped:
        return None
    return replace(msg, wraps=tuple(wraps), blinded=tuple(blinded), signature=b"")


def _forgeries(
    scheme: RekeyScheme,
    attacker: MemberId,
    genuine: RekeyMessage,
    tampered: RekeyMessage,
) -> Iterator[tuple[str, RekeyMessage]]:
    """The ways the attacker can try to pass off tampered, each with a description."""
    key = scheme.signing_key(attacker)  # attacker's own key
    assert key is not None

    def signed(msg: RekeyMessage) -> RekeyMessage:
        return replace(msg, signature=sign(key, message_bytes(msg)))

    yield "under its own name", signed(replace(tampered, sender=attacker))
    yield "signed with its own key", signed(tampered)
    yield (
        "with the genuine signature",
        replace(tampered, signature=genuine.signature),
    )


def forged_rekey(
    scheme: RekeyScheme, attacker: MemberId, victim: MemberId
) -> GameResult:
    """Experiment 6: a current member sends the victim a fake rekey message.

    Joins a new member and, just before each genuine message reaches the victim,
    delivers forged versions of it. The attacker wins if the victim accepts one.

    Raises ValueError if attacker and victim aren't two current members, if the
    attacker is a real sender in this rekey, or if nothing could be forged.

    Expected results, the same for TGDH, Star and LKH:
        - With signatures: the victim rejects all forgeries
        - Without signatures: the victim accepts one. In Star/LKH this needs a join
          that is rekeyed under a key the attacker also holds, else ValueError"""
    if attacker == victim or not {attacker, victim} <= scheme.members():
        raise ValueError("attacker and victim must be two different current members")

    genuine_deliver = scheme.deliver
    rng = KeySource()
    # every node that existed before the join
    known = {KeyRef(n.id, n.version) for n in scheme.snapshot().nodes}
    senders: set[MemberId | None] = set()
    attempts = 0
    accepted: str | None = None

    def intercept(member: MemberId, msg: RekeyMessage) -> DeliveryResult:
        nonlocal attempts, accepted
        if member == victim:
            senders.add(msg.sender)
            tampered = _tamper(scheme, attacker, msg, known, rng)
            known.update(entry.node for entry in msg.blinded)
            if tampered is not None and accepted is None:
                # tries each variant and stops at the first one accepted
                for how, fake in _forgeries(scheme, attacker, msg, tampered):
                    attempts += 1
                    if genuine_deliver(victim, fake).accepted:
                        accepted = how
                        break
        return genuine_deliver(member, msg)

    scheme.deliver = intercept  # type: ignore[method-assign]
    try:
        scheme.join(_unused_id(scheme))
    finally:
        # schemes call self.deliver, so setting it on the object routes every delivery
        # through intercept. Here we remove the patch
        del scheme.deliver

    if attacker in senders:
        raise ValueError("the attacker is a real sender in this rekey, pick another")
    if attempts == 0:
        raise ValueError("no message to the victim could be forged")

    won = accepted is not None
    outcome = f"accepted one {accepted}" if won else "rejected all"
    detail = f"forgeries from u{attacker} to u{victim}: {attempts}, {outcome}"
    broken = (scheme.epoch,) if won else ()
    return GameResult("forged_rekey", won, broken, detail)


def leaked_key(
    transcript: Transcript, epochs: Sequence[EpochRecord], epoch: Epoch, dh: DHParams
) -> GameResult:
    """Experiment 7: an outsider learns the group key of one epoch.

    The outsider wins if that key and the transcript let it read any other epoch. Raises
    ValueError if the epoch has no record.

    Expected results:
        - For correct TGDH: the group key is an HKDF output of the root secret, so it
          can't be used in a DH step.
        - For Star/LKH: if a join sends the new group key encrypted under the old one,
          the outsider will read later epochs.
    """
    leaked = next((r for r in epochs if r.epoch == epoch), None)
    if leaked is None:
        raise ValueError(f"no record for epoch {epoch}")

    # start with group key, get all keys that can be derived from it
    keys = closure([leaked.group_key], transcript, dh)
    # the leaked epoch is excluded as reading it is a given, therefore broken lists only
    # the extra damage
    others = [r for r in epochs if r.epoch != epoch]
    broken = _readable(keys, transcript, others)

    # Splits the result into past and future epochs
    earlier = sum(e < epoch for e in broken)
    detail = (
        f"the key of epoch {epoch} also reads {earlier} earlier and "
        f"{len(broken) - earlier} later epochs"
    )
    return GameResult("leaked_key", bool(broken), broken, detail)
