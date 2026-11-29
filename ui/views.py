"""Turns core objects into JSON for the browser, field by field.

Rules about keys:
- Snapshot, EventCost, Violation and GameResult hold no key bytes and go through
  to_jsonable().
- KeyRing, Acquisition and EpochRecord are never sent whole.
- A key value leaves the server only through a Knowledge with reveal set, which holds
  the values of one perspective. Otherwise a key is shown as its fingerprint.
- Signing keys are never read here.
"""

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from scalable_group_rekeying.costs import CostCounter
from scalable_group_rekeying.crypto import (
    KEY_LEN,
    key_to_int,
    message_bytes,
    unwrap,
    verify,
    wrap_context,
)
from scalable_group_rekeying.scheme import RekeyScheme
from scalable_group_rekeying.types import (
    Batch,
    BlindedKey,
    Epoch,
    EpochRecord,
    KeyRef,
    RekeyMessage,
    Snapshot,
    Wrap,
    to_jsonable,
)
from ui.access import Spec
from ui.session import SLOW_GROUP_WARN, TGDH_WARN, Frozen, Json, Session

SHOW_AS_NUMBER = 9  # bytes: values of the toy DH group are also shown in decimal
WALKTHROUGH_LIMIT = 300


def fingerprint(value: bytes) -> str:
    """The first 8 hex characters of SHA-256, which name a key without revealing it."""
    return hashlib.sha256(value).hexdigest()[:8]


def ref_json(ref: KeyRef) -> Json:
    return {"node": ref.node, "version": ref.version}


def number_or_none(value: bytes) -> str | None:
    """A toy-group value in decimal. A string, as JavaScript would round it."""
    return str(key_to_int(value)) if len(value) <= SHOW_AS_NUMBER else None


@dataclass(frozen=True, slots=True)
class Knowledge:
    """What one perspective can compute, for display."""

    keys: frozenset[bytes]  # its closure
    refs: Mapping[KeyRef, bytes]  # the values it can name
    reveal: bool

    def key(self, value: bytes) -> Json:
        """A key as the browser may see it: always the fingerprint, the value only
        when reveal is on."""
        shown: Json = {"fp": fingerprint(value)}
        if self.reveal:
            shown["value"] = value.hex()
            shown["number"] = number_or_none(value)
        return shown


def named_refs(
    spec: Spec, frozen: Frozen, keys: frozenset[bytes]
) -> Mapping[KeyRef, bytes]:
    """The refs under which the perspective's values are known: its own ring entries,
    then any other ring entry whose value its closure reached."""
    refs: dict[KeyRef, bytes] = {}
    for member in spec.members if spec.kind == "member" else ():
        for held in frozen.rings[member].history:
            refs[held.ref] = held.key
    for ring in frozen.rings.values():
        for held in ring.history:
            if held.key in keys:
                refs.setdefault(held.ref, held.key)
    return refs


# ---------- rekey messages ----------


def message_size(message: RekeyMessage, batch: Batch) -> int:
    """The size the core's cost counter gives this message."""
    cost = CostCounter().finish(
        epoch=message.epoch,
        batch=batch,
        members_before=0,
        height=0,
        messages=[message],
    )
    return cost.bytes_on_wire


def _opened(w: Wrap, epoch: Epoch, knowledge: Knowledge) -> Json | None:
    """How the perspective opens a wrap, trying the key the wrap names first. None if
    nothing it knows opens it."""
    context = wrap_context(w.wrapper, w.payloads, epoch)
    named = knowledge.refs.get(w.wrapper)
    candidates: Iterable[bytes] = (
        [named, *knowledge.keys] if named is not None else knowledge.keys
    )
    for key in candidates:
        plaintext = unwrap(key, w.blob, context)
        if plaintext is None:
            continue
        payloads = [
            plaintext[i : i + KEY_LEN] for i in range(0, len(plaintext), KEY_LEN)
        ]
        return {
            "key": knowledge.key(key),
            "payloads": [
                {"ref": ref_json(ref), **knowledge.key(value)}
                for ref, value in zip(w.payloads, payloads, strict=False)
            ],
        }
    return None


def _blinded(entry: BlindedKey, knowledge: Knowledge | None) -> Json:
    """A published node. The blinded key is public, so it is always sent."""
    shown: Json = {
        "node": ref_json(entry.node),
        "children": [ref_json(child) for child in entry.children],
        "member": entry.member,
        "bk": entry.bk.hex(),
        "bk_fp": fingerprint(entry.bk) if entry.bk else None,
        "bk_number": number_or_none(entry.bk) if entry.bk else None,
    }
    if knowledge is not None:
        secret = knowledge.refs.get(entry.node)
        shown["secret"] = None if secret is None else knowledge.key(secret)
    return shown


def message_json(
    index: int,
    message: RekeyMessage,
    batch: Batch,
    scheme: RekeyScheme,
    knowledge: Knowledge | None,
) -> Json:
    """One rekey message, as everyone on the network sees it, plus what the chosen
    perspective can open."""
    signed = bool(message.signature)
    public = scheme.public_key(message.sender) if signed else None
    wraps = []
    for w in message.wraps:
        shown: Json = {
            "wrapper": ref_json(w.wrapper),
            "payloads": [ref_json(ref) for ref in w.payloads],
            "blob": w.blob.hex(),
            "blob_len": len(w.blob),
        }
        if knowledge is not None:
            shown["opened"] = _opened(w, message.epoch, knowledge)
        wraps.append(shown)
    return {
        "index": index,
        "epoch": message.epoch,
        "sender": message.sender,
        "recipient": message.recipient,
        "size": message_size(message, batch),
        "signed": signed,
        "signature": message.signature.hex(),
        "signature_valid": None
        if not signed
        else public is not None
        and verify(public, message_bytes(message), message.signature),
        "wraps": wraps,
        "blinded": [_blinded(entry, knowledge) for entry in message.blinded],
    }


# ---------- a perspective ----------


def _group_key(record: EpochRecord, knowledge: Knowledge) -> Json:
    return {
        "ref": ref_json(record.group_ref),
        "epoch": record.epoch,
        "label": f"group key of epoch {record.epoch}",
        "holders": sorted(record.members),
        **knowledge.key(record.group_key),
    }


def _given(spec: Spec, frozen: Frozen, knowledge: Knowledge) -> list[Json]:
    """What the perspective was handed, with when it got it. The all-knowing view
    also has each epoch's group key."""
    if spec.kind == "eve":
        return []
    if spec.kind == "epoch":
        return [_group_key(frozen.records[spec.epoch], knowledge)]
    owners = tuple(frozen.rings) if spec.kind == "all" else spec.members
    rows: dict[tuple[KeyRef, bytes], Json] = {}
    for member in owners:
        for held in frozen.rings[member].history:
            row = rows.get((held.ref, held.key))
            if row is None:
                rows[held.ref, held.key] = {
                    "ref": ref_json(held.ref),
                    "epoch": held.epoch,
                    "holders": [member],
                    **knowledge.key(held.key),
                }
            else:
                row["epoch"] = min(row["epoch"], held.epoch)
                if member not in row["holders"]:
                    row["holders"].append(member)
    listed = list(rows.values())
    if spec.kind == "all":
        listed += [_group_key(record, knowledge) for record in frozen.records]
    return sorted(
        listed,
        key=lambda r: (r["epoch"], r["ref"]["node"], r["ref"]["version"]),
    )


def _derived(spec: Spec, frozen: Frozen, knowledge: Knowledge) -> list[Json]:
    """What the closure adds to what was given, labelled where a ref is known."""
    if spec.kind == "all":
        return []
    if spec.kind == "epoch":
        given = {frozen.records[spec.epoch].group_key}
    else:
        given = {held.key for m in spec.members for held in frozen.rings[m].history}
    labels: dict[bytes, set[KeyRef]] = {}
    for ref, value in knowledge.refs.items():
        labels.setdefault(value, set()).add(ref)
    return [
        {
            "refs": [ref_json(ref) for ref in sorted(labels.get(value, ()))],
            **knowledge.key(value),
        }
        for value in sorted(knowledge.keys - given, key=fingerprint)
    ]


def walkthrough(frozen: Frozen, knowledge: Knowledge) -> list[Json]:
    """Which key opens which wrap, and which child secret and sibling blinded key
    belong to each parent secret the perspective has. The pairs are those the messages
    publish; every value is one the core computed."""
    steps: list[Json] = []
    bks: dict[KeyRef, bytes] = {}
    parents: dict[KeyRef, tuple[KeyRef, ...]] = {}
    for index, message in enumerate(frozen.rekeys):
        for entry in message.blinded:
            if entry.bk:
                bks[entry.node] = entry.bk
            if len(entry.children) == 2:
                parents[entry.node] = entry.children
        for w in message.wraps:
            if len(steps) >= WALKTHROUGH_LIMIT:
                break
            opened = _opened(w, message.epoch, knowledge)
            if opened is not None:
                steps.append(
                    {
                        "type": "unwrap",
                        "epoch": message.epoch,
                        "message": index,
                        "wrapper": ref_json(w.wrapper),
                        **opened,
                    }
                )
    for parent, (left, right) in sorted(parents.items()):
        if len(steps) >= WALKTHROUGH_LIMIT:
            break
        if parent not in knowledge.refs:
            continue
        for child, sibling in ((left, right), (right, left)):
            if child in knowledge.refs and sibling in bks:
                steps.append(
                    {
                        "type": "dh",
                        "parent": ref_json(parent),
                        "child": ref_json(child),
                        "sibling": ref_json(sibling),
                        "parent_key": knowledge.key(knowledge.refs[parent]),
                        "child_key": knowledge.key(knowledge.refs[child]),
                        "sibling_bk": bks[sibling].hex(),
                        "sibling_bk_fp": fingerprint(bks[sibling]),
                        "sibling_bk_number": number_or_none(bks[sibling]),
                    }
                )
                break
    return steps


def perspective(
    spec: Spec,
    frozen: Frozen,
    knowledge: Knowledge,
    snapshot: Snapshot | None,
    readable: list[Json] | None,
) -> Json:
    """Everything about one perspective. snapshot is the tree at the chosen epoch, as
    this viewer sees it if it is a member."""
    held: list[int] = []
    copath: list[int] = []
    if snapshot is not None:
        if spec.kind == "member":
            held = [n.id for n in snapshot.nodes if n.held]
            copath = [n.id for n in snapshot.nodes if n.on_copath]
        elif spec.kind == "all":
            held = [n.id for n in snapshot.nodes]
        else:  # the nodes whose key the closure reached
            reached = {fingerprint(value) for value in knowledge.keys}
            held = [n.id for n in snapshot.nodes if n.key_fp in reached]
    received = []
    for index, message in enumerate(frozen.rekeys):
        entry = {
            "index": index,
            "epoch": message.epoch,
            "sender": message.sender,
            "recipient": message.recipient,
            "wraps": len(message.wraps),
            "blinded": len(message.blinded),
        }
        if spec.kind != "member":
            received.append(entry)
            continue
        me = spec.members[0]
        if me in frozen.records[message.epoch].members and message.recipient in (
            None,
            me,
        ):
            received.append({**entry, "own": message.sender == me})
    return {
        "viewer": spec.text,
        "kind": spec.kind,
        "title": spec.title(frozen),
        "reveal": knowledge.reveal,
        "given": _given(spec, frozen, knowledge),
        "derived": _derived(spec, frozen, knowledge),
        "held": held,
        "copath": copath,
        "received": received,
        "network_messages": len(frozen.rekeys),
        "readable": readable,
        "walkthrough": walkthrough(frozen, knowledge),
        "p": str(frozen.dh.p) if frozen.dh.p < 2**72 else None,
    }


# ---------- the session ----------


def snapshot_json(snapshot: Snapshot) -> Json:
    result = to_jsonable(snapshot)
    assert isinstance(result, dict)
    return result


def timeline_entry(session: Session, epoch: int) -> Json:
    info = session.history[epoch]
    record = session.simulator.epochs[epoch]
    return {
        "epoch": epoch,
        "events": to_jsonable(record.batch.events),
        "t_apply": record.batch.t_apply,
        "mode": info.mode,
        "cost": to_jsonable(info.outcome.cost),
        "first_message": info.first_message,
        "messages": len(info.outcome.messages),
        "members": sorted(record.members),
        "group_fp": fingerprint(record.group_key),
    }


def violations_json(session: Session) -> list[Json]:
    """The verifier's findings. They are an unordered set, so sorted for display."""
    found = sorted(
        session.recorder.verifier.violations,
        key=lambda v: (v.epoch, v.check, v.member or 0, v.detail),
    )
    result = to_jsonable(found)
    assert isinstance(result, list)
    return result


def verifier_json(session: Session) -> Json:
    recorder = session.recorder
    violations = violations_json(session)
    if violations:
        status = "fail"
    elif recorder.error:
        status = "error"
    elif recorder.checked_through < session.epoch:
        status = "incomplete"
    else:
        status = "pass"
    return {
        "status": status,
        "every_event": recorder.verifier.secrecy_every_event,
        "checked_through": recorder.checked_through,
        "running": session.check_running,
        "error": recorder.error or session.check_error,
        "violations": violations,
    }


def state_json(session: Session) -> Json:
    members = session.members
    warnings = []
    if session.setup.scheme == "tgdh" and len(members) > TGDH_WARN:
        warnings.append(f"More than {TGDH_WARN} TGDH members: actions take seconds.")
    slow = session.setup.scheme == "tgdh" and session.setup.group == "2048"
    if slow and len(members) > SLOW_GROUP_WARN:
        warnings.append(
            f"More than {SLOW_GROUP_WARN} members with the 2048-bit group is very slow."
        )
    return {
        "session": {
            "id": session.id,
            "setup": session.setup.to_json(),
            "epoch": session.epoch,
            "members": sorted(members),
            "former": sorted(session.ever - members),
            "next_id": session.next_id(),
            "supports_batch": session.simulator.scheme.supports_batch,
            "broken": session.broken,
            "warnings": warnings,
        },
        "timeline": [timeline_entry(session, e) for e in range(session.epoch + 1)],
        "verifier": verifier_json(session),
        "messages": [
            {
                "id": m.id,
                "sender": m.sender,
                "text": m.text,
                "epoch": m.epoch,
                "ref": ref_json(m.ref),
                "blob": m.blob.hex(),
                "queued_leavers": list(m.queued_leavers),
            }
            for m in session.messages
        ],
        "queue": to_jsonable(session.queue),
        "churn": {"remaining": len(session.churn), "total": session.churn_total},
    }
