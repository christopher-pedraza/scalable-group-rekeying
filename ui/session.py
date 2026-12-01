"""One demo group: a Simulator, its verifier and the log needed to replay it.

The group is created and changed only through Simulator.init and Simulator.apply.
"""

import secrets
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from scalable_group_rekeying.crypto import NONCE_LEN, seal
from scalable_group_rekeying.scheme import RekeyOutcome, make_scheme
from scalable_group_rekeying.simulator import Observer, Simulator
from scalable_group_rekeying.types import (
    DH_MODP,
    DH_TOY,
    Batch,
    DHParams,
    Epoch,
    EpochRecord,
    Event,
    EventKind,
    Fault,
    KeyRef,
    KeyRing,
    MemberId,
    RekeyMessage,
    SchemeConfig,
    Snapshot,
    Transcript,
)
from scalable_group_rekeying.verifier import Verifier

Json = dict[str, Any]

SCHEMES = ("star", "lkh", "tgdh")  # the names make_scheme() knows
GROUPS: dict[str, DHParams] = {"toy": DH_TOY, "2048": DH_MODP}
MIN_DEGREE, MAX_DEGREE = 2, 8
TGDH_WARN, TGDH_MAX = 256, 1024
MAX_MEMBERS = 4096  # a limit of this UI, for schemes that have none
SLOW_GROUP_WARN = 64  # members, with the 2048-bit group
EVERY_EVENT_MAX = 128  # larger groups check the history only on request
SLOW_CHECK_SECONDS = 2.0  # so does a session whose last check took longer
MAX_TEXT = 500
MAX_SEED = 2**53 - 1


class ApiError(Exception):
    """A request the UI refuses, with the HTTP status to answer it with."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def describe(error: Exception) -> str:
    """An error as text for the browser. Only messages the core raises on purpose are
    passed on, so no key can slip out inside an unexpected error."""
    if isinstance(error, NotImplementedError):
        return "not implemented yet"
    if isinstance(error, ApiError | ValueError | RuntimeError):
        return str(error)
    return f"{type(error).__name__} (details in the server's terminal)"


# ---------- reading request fields ----------


def require_int(
    data: Mapping[str, Any],
    name: str,
    low: int,
    high: int,
    default: int | None = None,
) -> int:
    """data[name] as a whole number between low and high."""
    value = data.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApiError(f"{name} must be a whole number")
    if not low <= value <= high:
        raise ApiError(f"{name} must be from {low} to {high}")
    return value


def require_bool(data: Mapping[str, Any], name: str, default: bool = False) -> bool:
    value = data.get(name, default)
    if not isinstance(value, bool):
        raise ApiError(f"{name} must be true or false")
    return value


def require_choice(
    data: Mapping[str, Any], name: str, choices: Sequence[str], default: str
) -> str:
    value = data.get(name, default)
    if not isinstance(value, str) or value not in choices:
        raise ApiError(f"{name} must be one of {', '.join(choices)}")
    return value


# ---------- setup ----------


@dataclass(frozen=True, slots=True)
class Setup:
    """Everything chosen in the setup panel. With the log, it replays a session."""

    scheme: str = "tgdh"
    seed: int = 1
    n: int = 8
    degree: int = 4
    group: str = "toy"
    sign: bool = True
    fault: Fault = Fault.NONE

    def config(self) -> SchemeConfig:
        return SchemeConfig(
            seed=self.seed,
            degree=self.degree,
            dh=GROUPS[self.group],
            fault=self.fault,
            sign=self.sign,
        )

    def members(self) -> list[MemberId]:
        return [MemberId(m) for m in range(1, self.n + 1)]

    def to_json(self) -> Json:
        return {
            "scheme": self.scheme,
            "seed": self.seed,
            "n": self.n,
            "degree": self.degree,
            "group": self.group,
            "sign": self.sign,
            "fault": self.fault.value,
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Setup":
        """Validates a setup sent by the browser or read from a file."""
        base = cls()
        scheme = require_choice(data, "scheme", SCHEMES, base.scheme)
        faults = tuple(f.value for f in Fault)
        setup = cls(
            scheme=scheme,
            seed=require_int(data, "seed", 0, MAX_SEED, base.seed),
            n=require_int(data, "n", 1, MAX_MEMBERS, base.n),
            degree=require_int(data, "degree", MIN_DEGREE, MAX_DEGREE, base.degree),
            group=require_choice(data, "group", tuple(GROUPS), base.group),
            sign=require_bool(data, "sign", base.sign),
            fault=Fault(require_choice(data, "fault", faults, base.fault.value)),
        )
        check_size(scheme, setup.n)
        make_scheme(scheme, setup.config())  # ValueError for an unsupported fault
        return setup


def check_size(scheme: str, members: int) -> None:
    """Refuses groups that are too large to run."""
    limit = TGDH_MAX if scheme == "tgdh" else MAX_MEMBERS
    if members > limit:
        raise ApiError(f"{scheme} is limited to {limit} members here, not {members}")


def check_growth(scheme: str, members: int, events: Sequence[Event]) -> None:
    """Refuses events that would take the group over its limit on the way."""
    for event in events:
        members += -1 if event.kind is EventKind.LEAVE else 1
        check_size(scheme, members)


# ---------- the action log ----------


@dataclass(frozen=True, slots=True)
class Change:
    """Membership events applied by one user action."""

    events: tuple[Event, ...]
    grouped: bool  # the user asked for one batch
    t_apply: float


@dataclass(frozen=True, slots=True)
class Send:
    """A UI message. It changes no group state, so replays skip it."""

    sender: MemberId
    text: str
    queued_leavers: tuple[MemberId, ...] = ()


LogEntry = Change | Send


def plan_batches(change: Change, supports_batch: bool) -> list[Batch]:
    """One batch if asked for and supported, otherwise one event per batch."""
    if change.grouped and supports_batch and len(change.events) > 1:
        return [Batch(change.events, change.t_apply)]
    return [Batch((event,), change.t_apply) for event in change.events]


def how_applied(change: Change, supports_batch: bool) -> str:
    """The label for how a change reaches the scheme."""
    if len(change.events) == 1:
        return "single event"
    if change.grouped and supports_batch:
        return "one batch"
    if change.grouped:
        return "one at a time (scheme cannot batch)"
    return "one at a time"


def new_simulator(setup: Setup, observers: Sequence[Observer] = ()) -> Simulator:
    """A fresh group, initialised."""
    simulator = Simulator(make_scheme(setup.scheme, setup.config()), observers)
    simulator.init(setup.members())
    return simulator


def replay(
    setup: Setup, log: Sequence[LogEntry], *, upto: int | None = None
) -> Simulator:
    """A disposable copy of a session: the same seed and the same batches, stopping at
    epoch `upto` if given. Anything may be done to it."""
    simulator = new_simulator(setup)
    supports_batch = simulator.scheme.supports_batch
    for entry in log:
        if not isinstance(entry, Change):
            continue
        for batch in plan_batches(entry, supports_batch):
            if upto is not None and len(simulator.epochs) > upto:
                return simulator
            simulator.apply(batch)
    return simulator


# ---------- the verifier ----------


class Recorder:
    """Passes the simulator's observer call on to the verifier, and notes how far the
    history checks have got. A verifier error must not hide the rekey that happened."""

    def __init__(self, verifier: Verifier) -> None:
        self.verifier = verifier
        self.checked_through = -1  # last epoch covered by a history check
        self.error: str | None = None
        self.slow = False  # a check took too long to repeat after every event

    def after_apply(
        self,
        scheme: Any,
        outcome: RekeyOutcome,
        transcript: Transcript,
        epochs: Sequence[EpochRecord],
    ) -> None:
        start = time.perf_counter()
        try:
            self.verifier.after_apply(scheme, outcome, transcript, epochs)
        except Exception as error:
            self.error = f"epoch {outcome.epoch}: {describe(error)}"
            return
        if self.verifier.secrecy_every_event:
            self.checked_through = outcome.epoch
            self.slow = time.perf_counter() - start > SLOW_CHECK_SECONDS


# ---------- the session ----------


@dataclass(slots=True)
class EpochInfo:
    """What the UI keeps about one epoch."""

    outcome: RekeyOutcome
    first_message: int  # index of its first message in transcript.rekeys
    mode: str
    snapshot: Snapshot | None  # the global view right after the batch
    note: str | None  # why there is no snapshot


@dataclass(frozen=True, slots=True)
class UiMessage:
    """Text sent from the UI. Kept apart from the transcript, whose data list must hold
    exactly one probe per epoch."""

    id: int
    sender: MemberId
    text: str
    epoch: Epoch
    ref: KeyRef  # the ref of the key it was sealed under
    blob: bytes
    queued_leavers: tuple[MemberId, ...]  # queued to leave, not yet removed


@dataclass(frozen=True, slots=True)
class Frozen:
    """A copy of everything the verifier and the adversary computations read, taken at
    one epoch, so that slow work never races a later action."""

    session: int
    epoch: int
    dh: DHParams
    rekeys: tuple[RekeyMessage, ...]
    probes: tuple[Any, ...]  # DataMessage per epoch
    records: tuple[EpochRecord, ...]
    rings: dict[MemberId, KeyRing]  # history up to this epoch, of everyone ever in

    def transcript(self, upto: int | None = None) -> Transcript:
        """What an eavesdropper had seen by the end of epoch `upto`."""
        limit = self.epoch if upto is None else upto
        return Transcript(
            [m for m in self.rekeys if m.epoch <= limit],
            [d for d in self.probes if d.epoch <= limit],
        )


class Session:
    """The group shown on screen. Not thread-safe: the caller holds a lock for every
    method except replayed(), which has its own."""

    def __init__(self, session_id: int, setup: Setup) -> None:
        check_size(setup.scheme, setup.n)
        self.id = session_id
        self.setup = setup
        every = self._every_event(setup.n)
        self.recorder = Recorder(Verifier(secrecy_every_event=every))
        scheme = make_scheme(setup.scheme, setup.config())
        self.simulator = Simulator(scheme, [self.recorder])
        self.history: list[EpochInfo] = []
        self.log: list[LogEntry] = []
        self.queue: list[Event] = []
        self.messages: list[UiMessage] = []
        self.broken: str | None = None
        self.check_running = False
        self.check_error: str | None = None
        self.churn: list[Change] = []
        self.churn_total = 0
        self.clock = 0.0  # logical time: one step per action, not seconds
        self._next_seq = setup.n  # init() uses the numbers before it
        self._frozen: Frozen | None = None
        self._replays: dict[int, Simulator] = {}
        self._replay_lock = threading.Lock()
        self._record(self.simulator.init(setup.members()), "initial group")

    # ---- reading ----

    @property
    def epoch(self) -> int:
        """The last epoch that was fully recorded."""
        return len(self.history) - 1

    @property
    def members(self) -> frozenset[MemberId]:
        return self.simulator.epochs[self.epoch].members

    @property
    def ever(self) -> frozenset[MemberId]:
        """Everyone who has been a member at some epoch."""
        records = self.simulator.epochs[: self.epoch + 1]
        return frozenset().union(*(r.members for r in records))

    def next_id(self, extra: Sequence[Event] = ()) -> MemberId:
        """An id that nobody has had and no queued event uses."""
        used = {int(m) for m in self.ever}
        used |= {int(e.member) for e in [*self.queue, *extra]}
        return MemberId(max(used) + 1)

    def check_epoch(self, epoch: int | None) -> int:
        if epoch is None:
            return self.epoch
        if not 0 <= epoch <= self.epoch:
            raise ApiError(f"there is no epoch {epoch}")
        return epoch

    def snapshot(self, epoch: int, viewer: MemberId | None) -> Snapshot | None:
        """The tree without replaying, if the session still has it: the stored global
        view, or the live scheme's view at the current epoch. None otherwise."""
        info = self.history[epoch]
        if viewer is None:
            if info.snapshot is None:
                raise ApiError(info.note or "no snapshot", 501)
            return info.snapshot
        if epoch == self.epoch and not self.broken:
            return self.simulator.scheme.snapshot(viewer)
        return None

    def replayed(
        self, epoch: int, log: Sequence[LogEntry], viewer: MemberId
    ) -> Snapshot:
        """A past tree as one viewer saw it, from a disposable copy stopped there."""
        with self._replay_lock:
            copy = self._replays.pop(epoch, None) or replay(self.setup, log, upto=epoch)
            self._replays[epoch] = copy  # newest last
            if len(self._replays) > 3:
                del self._replays[next(iter(self._replays))]
            try:
                return copy.scheme.snapshot(viewer)
            except KeyError:  # not a member yet at that epoch
                return copy.scheme.snapshot()

    def frozen(self) -> Frozen:
        """The copy for the current epoch, made once per epoch."""
        epoch = self.epoch
        if self._frozen is None or self._frozen.epoch != epoch:
            scheme = self.simulator.scheme
            rings = {}
            for member in sorted(self.ever):
                held = scheme.keyring(member).history
                rings[member] = KeyRing(member, [a for a in held if a.epoch <= epoch])
            transcript = self.simulator.transcript
            self._frozen = Frozen(
                session=self.id,
                epoch=epoch,
                dh=scheme.config.dh,
                rekeys=tuple(m for m in transcript.rekeys if m.epoch <= epoch),
                probes=tuple(d for d in transcript.data if d.epoch <= epoch),
                records=tuple(self.simulator.epochs[: epoch + 1]),
                rings=rings,
            )
        return self._frozen

    # ---- membership ----

    def parse_events(self, items: object) -> list[Event]:
        """Events from [{"kind": ..., "member": ...}]. A join without a member gets the
        next unused id. Whether an event is allowed is for the core to decide."""
        if not isinstance(items, list) or not items:
            raise ApiError("events must be a non-empty list")
        if len(items) > MAX_MEMBERS:
            raise ApiError("too many events")
        events: list[Event] = []
        kinds = tuple(k.value for k in EventKind)
        for item in items:
            if not isinstance(item, dict):
                raise ApiError("each event must be an object")
            kind = EventKind(require_choice(item, "kind", kinds, ""))
            if item.get("member") is None and kind is EventKind.JOIN:
                member = self.next_id(events)
            else:
                member = MemberId(require_int(item, "member", 1, MAX_SEED))
            seq = self._next_seq + len(events)
            events.append(Event(seq, kind, member, self.clock))
        return events

    def apply(self, events: Sequence[Event], grouped: bool) -> int:
        """Applies events now. Returns the number of new epochs."""
        return self.apply_change(Change(tuple(events), grouped, self.clock))

    def apply_change(self, change: Change) -> int:
        """Sends a change to the scheme, batch by batch. Batches applied before one
        that fails stay applied and are logged."""
        self._require_working()
        check_growth(self.setup.scheme, len(self.members), change.events)
        supports_batch = self.simulator.scheme.supports_batch
        mode = how_applied(change, supports_batch)
        done: list[Event] = []
        epochs = 0
        try:
            for batch in plan_batches(change, supports_batch):
                self._apply_batch(batch, mode)
                done += batch.events
                epochs += 1
        except ValueError as error:
            if not done:
                raise
            raise ApiError(
                f"applied {len(done)} of {len(change.events)} events, then: {error}"
            ) from error
        finally:
            if done:
                self.log.append(replace(change, events=tuple(done)))
                self._next_seq = max(self._next_seq, max(e.seq for e in done) + 1)
                self.clock = max(self.clock, change.t_apply) + 1
        return epochs

    def add_to_queue(self, events: Sequence[Event]) -> None:
        """Holds events back, to be applied later as the batch window."""
        self._require_working()
        self.queue += events
        self._next_seq = max(self._next_seq, max(e.seq for e in events) + 1)
        self.clock += 1

    def apply_queue(self, grouped: bool) -> int:
        """Applies the queued events. Those that were not applied stay queued."""
        if not self.queue:
            raise ApiError("the queue is empty")
        events = tuple(self.queue)
        logged = len(self.log)
        try:
            return self.apply_change(Change(events, grouped, self.clock))
        finally:
            for entry in self.log[logged:]:
                if isinstance(entry, Change):
                    for event in entry.events:
                        self.queue.remove(event)

    def send(
        self,
        sender: MemberId,
        text: str,
        queued_leavers: tuple[MemberId, ...] | None = None,
    ) -> UiMessage:
        """Seals text under the group key the sender itself believes is current.
        queued_leavers is only passed when a saved session is loaded."""
        self._require_working()
        if sender not in self.members:
            raise ApiError("only a current member can send")
        if not text or len(text) > MAX_TEXT:
            raise ApiError(f"the text must have 1 to {MAX_TEXT} characters")
        held = self.simulator.scheme.member_group_key(sender)
        if held is None:
            raise ApiError(f"u{sender} has no group key")
        ref, key = held
        epoch = Epoch(self.epoch)
        # A random nonce: the scheme's KeySource must not be drawn from here, and a
        # second one with the same seed would repeat its nonces
        blob = seal(key, text.encode(), epoch, secrets.token_bytes(NONCE_LEN))
        if queued_leavers is None:
            queued_leavers = tuple(
                e.member for e in self.queue if e.kind is EventKind.LEAVE
            )
        message = UiMessage(
            len(self.messages), sender, text, epoch, ref, blob, queued_leavers
        )
        self.messages.append(message)
        self.log.append(Send(sender, text, queued_leavers))
        return message

    # ---- internals ----

    def _require_working(self) -> None:
        if self.broken:
            raise ApiError(f"this session is broken, reset it ({self.broken})", 409)

    def _every_event(self, size: int) -> bool:
        return self.setup.group == "toy" and size <= EVERY_EVENT_MAX

    def _apply_batch(self, batch: Batch, mode: str) -> None:
        joined = sum(e.kind is not EventKind.LEAVE for e in batch.events)
        size = len(self.members) + 2 * joined - len(batch.events)
        verifier = self.recorder.verifier
        verifier.secrecy_every_event = (
            self._every_event(size) and not self.recorder.slow
        )
        try:
            outcome = self.simulator.apply(batch)
        except Exception as error:
            recorded = len(self.simulator.epochs)
            half = self.simulator.scheme.epoch != recorded - 1
            if half or recorded != len(self.history):
                self.broken = f"an action failed halfway: {describe(error)}"
            raise
        self._record(outcome, mode)

    def _record(self, outcome: RekeyOutcome, mode: str) -> None:
        snapshot: Snapshot | None = None
        note: str | None = None
        try:
            snapshot = self.simulator.scheme.snapshot()
        except Exception as error:
            note = f"tree view: {describe(error)}"
        first = len(self.simulator.transcript.rekeys) - len(outcome.messages)
        self.history.append(EpochInfo(outcome, first, mode, snapshot, note))
