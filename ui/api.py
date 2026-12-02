"""The API: one method per route, each taking the request fields and returning JSON.

One lock protects the session. Slow work (closures, replays, games, comparisons, full
history checks) runs outside it, on frozen copies or disposable replays.
"""

import itertools
import json
import threading
import traceback
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

from scalable_group_rekeying.scheme import RekeyScheme, make_scheme
from scalable_group_rekeying.simulator import Simulator
from scalable_group_rekeying.types import (
    Event,
    EventKind,
    Fault,
    MemberId,
    SchemeConfig,
    to_jsonable,
)
from scalable_group_rekeying.verifier import Verifier
from ui import attacks, compare, live, scenarios, views
from ui.access import Access, Spec, parse_spec
from ui.jobs import Jobs
from ui.session import (
    EVERY_EVENT_MAX,
    MAX_DEGREE,
    MAX_MEMBERS,
    MAX_SEED,
    MIN_DEGREE,
    SCHEMES,
    SLOW_GROUP_WARN,
    TGDH_MAX,
    TGDH_WARN,
    ApiError,
    Change,
    Frozen,
    Json,
    Session,
    Setup,
    describe,
    require_bool,
    require_choice,
    require_int,
)

DATA_DIR = Path(__file__).resolve().parent / "data"
SAVE_VERSION = 1


def require_number(data: Mapping[str, Any], name: str, default: float = 0.0) -> float:
    value = data.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ApiError(f"{name} must be a number")
    if not 0 <= value <= 1e12:
        raise ApiError(f"{name} must be from 0 to 1e12")
    return float(value)


def query_int(query: Mapping[str, str], name: str) -> int | None:
    text = query.get(name)
    if text is None or text == "":
        return None
    if not (text.isascii() and text.isdigit() and len(text) <= 18):
        raise ApiError(f"{name} must be a whole number")
    return int(text)


def probe_scheme(name: str) -> Json:
    """What a scheme says it can do, read from the object, and whether it runs. A
    scheme that is missing or broken is reported, so the others stay usable."""
    entry: Json = {
        "name": name,
        "supports_batch": False,
        "supported_faults": [Fault.NONE.value],
        "implemented": False,
    }
    try:
        scheme = make_scheme(name)
        entry["supports_batch"] = scheme.supports_batch
        entry["supported_faults"] = [
            f.value for f in Fault if f in scheme.supported_faults
        ]
        # a stub can be created, but not initialised
        Simulator(scheme).init([MemberId(1), MemberId(2)])
        entry["implemented"] = True
    except NotImplementedError:
        pass
    except Exception as error:
        traceback.print_exc()
        entry["error"] = describe(error)
    return entry


def probe_workload() -> bool:
    """False while workload.py is a stub, or cannot be imported."""
    try:
        from scalable_group_rekeying import workload

        workload.random_events([MemberId(1)], 1, 0)
    except (NotImplementedError, ImportError, SyntaxError):
        return False
    except Exception:  # written but failing: let a churn request say why
        traceback.print_exc()
    return True


class _FrozenKeys:
    """The two things Verifier.check_history reads from a scheme: the key rings and
    the DH group. Taken from a frozen copy, so a check never races a later action."""

    def __init__(self, frozen: Frozen) -> None:
        self.config = SchemeConfig(dh=frozen.dh)
        self._rings = frozen.rings

    def keyring(self, member: MemberId) -> Any:
        return self._rings[member]


def check_frozen(frozen: Frozen) -> Verifier:
    """Verifier.check_history over everything up to the frozen epoch."""
    verifier = Verifier()
    verifier.check_history(
        cast(RekeyScheme, _FrozenKeys(frozen)), frozen.transcript(), frozen.records
    )
    return verifier


class App:
    def __init__(self, data_dir: Path = DATA_DIR, jobs: Jobs | None = None) -> None:
        self.data_dir = data_dir
        self.jobs = jobs or Jobs()
        self.access = Access()
        self.lock = threading.RLock()
        self.session: Session | None = None
        self.check_thread: threading.Thread | None = None
        self._ids = itertools.count(1)
        self._compared: tuple[tuple[int, int], Json] | None = None
        self.get = {
            "/api/meta": self.meta,
            "/api/state": self.state,
            "/api/snapshot": self.snapshot,
            "/api/messages": self.messages,
            "/api/perspective": self.perspective,
            "/api/access": self.access_of,
            "/api/compare": self.comparison,
            "/api/scenarios": self.scenario_list,
            "/api/experiments": self.experiments,
            "/api/experiments/output": self.experiment_output,
            "/api/experiments/results": self.experiment_results,
            "/api/save": self.save,
            "/api/live": self.live_list,
            "/api/live/run": self.live_run,
        }
        self.post = {
            "/api/new": self.new,
            "/api/reset": self.reset,
            "/api/event": self.event,
            "/api/preview": self.preview,
            "/api/queue": self.queue,
            "/api/queue/apply": self.queue_apply,
            "/api/queue/clear": self.queue_clear,
            "/api/message": self.message,
            "/api/verifier/run": self.verifier_run,
            "/api/game": self.game,
            "/api/fault": self.fault,
            "/api/scenario": self.scenario,
            "/api/experiments/run": self.experiment_run,
            "/api/experiments/cancel": self.experiment_cancel,
            "/api/load": self.load,
            "/api/churn": self.churn,
            "/api/churn/step": self.churn_step,
        }

    # ---- helpers ----

    def _require(self) -> Session:
        if self.session is None:
            raise ApiError("start a group first", 409)
        return self.session

    def _data(self, name: str) -> Any:
        """An editable data file, read again on every use."""
        try:
            return json.loads((self.data_dir / name).read_text())
        except (OSError, ValueError) as error:
            raise ApiError(f"ui/data/{name}: {error}", 500) from None

    def _start(self, setup: Setup) -> Session:
        return Session(next(self._ids), setup)

    def _use(self, session: Session) -> Json:
        """Makes session the one on screen."""
        with self.lock:
            self.session = session
            return views.state_json(session)

    def _frozen(self, viewer: str) -> tuple[Session, Frozen, Spec]:
        with self.lock:
            session = self._require()
            frozen = session.frozen()
        return session, frozen, parse_spec(viewer, frozen)

    # ---- the group ----

    def meta(self, query: Mapping[str, str]) -> Json:
        return {
            "schemes": [probe_scheme(name) for name in SCHEMES],
            "churn_implemented": probe_workload(),
            "limits": {
                "min_degree": MIN_DEGREE,
                "max_degree": MAX_DEGREE,
                "tgdh_warn": TGDH_WARN,
                "tgdh_max": TGDH_MAX,
                "max_members": MAX_MEMBERS,
                "slow_group_warn": SLOW_GROUP_WARN,
                "every_event_max": EVERY_EVENT_MAX,
                "max_seed": MAX_SEED,
            },
            "faults": self._data("faults.json"),
            "glossary": self._data("glossary.json"),
        }

    def state(self, query: Mapping[str, str]) -> Json:
        with self.lock:
            if self.session is None:
                return {"session": None}
            return views.state_json(self.session)

    def new(self, body: Json) -> Json:
        return self._use(self._start(Setup.from_json(body)))

    def reset(self, body: Json) -> Json:
        with self.lock:
            setup = self._require().setup
        return self._use(self._start(setup))

    def event(self, body: Json) -> Json:
        """Applies {"events": [...]}, or one {"kind": ..., "member": ...}."""
        with self.lock:
            session = self._require()
            single = [{"kind": body.get("kind"), "member": body.get("member")}]
            items = single if "kind" in body else body.get("events")
            events = session.parse_events(items)
            applied = session.apply(events, require_bool(body, "grouped"))
            return {**views.state_json(session), "applied": applied}

    def preview(self, body: Json) -> Json:
        with self.lock:
            session = self._require()
            events = tuple(session.parse_events(body.get("events")))
            setup, log = session.setup, list(session.log)
            change = Change(events, True, session.clock)
        return compare.preview(setup, log, change)

    def queue(self, body: Json) -> Json:
        with self.lock:
            session = self._require()
            session.add_to_queue(session.parse_events(body.get("events")))
            return views.state_json(session)

    def queue_apply(self, body: Json) -> Json:
        with self.lock:
            session = self._require()
            applied = session.apply_queue(require_bool(body, "grouped"))
            return {**views.state_json(session), "applied": applied}

    def queue_clear(self, body: Json) -> Json:
        with self.lock:
            session = self._require()
            session.queue.clear()
            return views.state_json(session)

    def message(self, body: Json) -> Json:
        with self.lock:
            session = self._require()
            sender = MemberId(require_int(body, "sender", 1, MAX_SEED))
            text = body.get("text")
            if not isinstance(text, str):
                raise ApiError("text must be a string")
            session.send(sender, text)
            return views.state_json(session)

    # ---- looking at it ----

    def snapshot(self, query: Mapping[str, str]) -> Json:
        """The tree at one epoch. viewer is a member id for that member's view; any
        other perspective gets the global view."""
        text = query.get("viewer") or "all"
        with self.lock:
            session = self._require()
            epoch = session.check_epoch(query_int(query, "epoch"))
            viewer = None
            if text.isascii() and text.isdigit():
                viewer = parse_spec(text, session.frozen()).members[0]
            snapshot = session.snapshot(epoch, viewer)
            log = list(session.log)
            record = session.simulator.epochs[epoch]
        replayed = snapshot is None
        if snapshot is None:
            assert viewer is not None
            snapshot = session.replayed(epoch, log, viewer)
        return {
            "session": session.id,
            "epoch": epoch,
            "replayed": replayed,
            "snapshot": views.snapshot_json(snapshot),
            "group": {
                "ref": views.ref_json(record.group_ref),
                "fp": views.fingerprint(record.group_key),
            },
        }

    def messages(self, query: Mapping[str, str]) -> Json:
        """The rekey messages of one epoch, with what a perspective can open."""
        with self.lock:
            session = self._require()
            epoch = session.check_epoch(query_int(query, "epoch"))
            frozen = session.frozen()
        knowledge = None
        title = None
        if query.get("viewer"):
            spec = parse_spec(query["viewer"], frozen)
            keys = self.access.closure(spec, frozen)
            refs = views.named_refs(spec, frozen, keys)
            knowledge = views.Knowledge(keys, refs, query.get("reveal") == "1")
            title = spec.title(frozen)
        info = session.history[epoch]
        with self.lock:
            listed = [
                views.message_json(
                    info.first_message + offset,
                    message,
                    info.outcome.batch,
                    session.simulator.scheme,
                    knowledge,
                )
                for offset, message in enumerate(info.outcome.messages)
            ]
        return {
            "session": session.id,
            "epoch": epoch,
            "viewer": query.get("viewer") or None,
            "title": title,
            "messages": listed,
        }

    def perspective(self, query: Mapping[str, str]) -> Json:
        session, frozen, spec = self._frozen(query.get("viewer") or "all")
        with self.lock:
            epoch = session.check_epoch(query_int(query, "epoch"))
            epoch = min(epoch, frozen.epoch)
            viewer = spec.members[0] if spec.kind == "member" else None
            info = session.history[epoch]
            snapshot = info.snapshot
            if viewer is not None:
                try:
                    snapshot = session.snapshot(epoch, viewer)
                except NotImplementedError:
                    snapshot = None
            log = list(session.log)
        if viewer is not None and snapshot is None and info.snapshot is not None:
            snapshot = session.replayed(epoch, log, viewer)
        keys = self.access.closure(spec, frozen)
        refs = views.named_refs(spec, frozen, keys)
        knowledge = views.Knowledge(keys, refs, query.get("reveal") == "1")
        readable = None
        if spec.kind != "all":
            readable = self.access.readable_epochs(spec, frozen)
        result = views.perspective(spec, frozen, knowledge, snapshot, readable)
        return {
            "session": session.id,
            "epoch": frozen.epoch,
            "tree_epoch": epoch,
            **result,
        }

    def access_of(self, query: Mapping[str, str]) -> Json:
        """Readable epochs and UI messages for one perspective."""
        session, frozen, spec = self._frozen(query.get("viewer") or "eve")
        if spec.kind == "all":
            raise ApiError("the all-knowing view is not a person")
        with self.lock:
            messages = list(session.messages)
        return {
            "session": session.id,
            "epoch": frozen.epoch,
            "viewer": spec.text,
            "title": spec.title(frozen),
            "readable": self.access.readable_epochs(spec, frozen),
            "messages": self.access.readable_messages(spec, frozen, messages),
        }

    # ---- the verifier ----

    def verifier_run(self, body: Json) -> Json:
        with self.lock:
            session = self._require()
            self._check_in_background(session)
            return views.state_json(session)

    def _check_in_background(self, session: Session) -> None:
        if session.check_running:
            raise ApiError("a check is already running", 409)
        frozen = session.frozen()
        session.check_running = True
        session.check_error = None

        def run() -> None:
            try:
                found = check_frozen(frozen)
            except Exception as error:
                with self.lock:
                    session.check_error = f"the check failed: {describe(error)}"
                    session.check_running = False
                return
            with self.lock:
                recorder = session.recorder
                recorder.verifier.violations |= found.violations
                recorder.checked_through = max(recorder.checked_through, frozen.epoch)
                session.check_running = False

        self.check_thread = threading.Thread(target=run, daemon=True)
        self.check_thread.start()

    # ---- games, faults and comparison ----

    def game(self, body: Json) -> Json:
        with self.lock:
            session = self._require()
            setup, log = session.setup, list(session.log)
        return attacks.play(setup, log, body)

    def fault(self, body: Json) -> Json:
        """Starts a group with a fault, runs the script that exposes it and keeps it
        on screen."""
        with self.lock:
            base = self.session.setup if self.session else Setup()
        if isinstance(body.get("setup"), dict):
            base = Setup.from_json(body["setup"])
        fault = require_choice(
            body, "fault", [f.value for f in Fault if f is not Fault.NONE], ""
        )
        setup = replace(base, fault=Fault(fault), n=max(base.n, 4))
        script = attacks.fault_script(self._data("faults.json"), fault)
        session = self._start(setup)  # ValueError if the scheme lacks the fault
        attacks.script_events(session, script["events"])
        leak = attacks.fault_leak(session, script)
        with self.lock:
            self.session = session
            if session.recorder.checked_through < session.epoch:
                self._check_in_background(session)
            return {
                **views.state_json(session),
                "fault": fault,
                "script": script,
                "leak": leak,
            }

    def comparison(self, query: Mapping[str, str]) -> Json:
        with self.lock:
            session = self._require()
            setup, log = session.setup, list(session.log)
            version = (session.id, sum(isinstance(e, Change) for e in log))
        if self._compared is None or self._compared[0] != version:
            self._compared = (version, compare.compare(setup, log))
        return {
            "session": session.id,
            **self._compared[1],
            "table": self._data("comparison.json"),
        }

    # ---- scenarios ----

    def scenario_list(self, query: Mapping[str, str]) -> Json:
        found = scenarios.load_all(self.data_dir / "scenarios")
        return {
            "scenarios": [
                {
                    "id": s["id"],
                    "title": s["title"],
                    "steps": len(s["steps"]),
                    "error": s.get("error"),
                }
                for s in found
            ]
        }

    def scenario(self, body: Json) -> Json:
        found = {s["id"]: s for s in scenarios.load_all(self.data_dir / "scenarios")}
        chosen = found.get(str(body.get("id")))
        if chosen is None:
            raise ApiError("no such scenario", 404)
        if chosen.get("error"):
            raise ApiError(f"the scenario file is broken: {chosen['error']}", 500)
        step = require_int(body, "step", 0, len(chosen["steps"]) - 1, 0)
        session, games = scenarios.run_to(next(self._ids), chosen, step)
        current = chosen["steps"][step]
        return {
            **self._use(session),
            "scenario": {
                "id": chosen["id"],
                "title": chosen["title"],
                "step": step,
                "steps": len(chosen["steps"]),
                "caption": current["caption"],
                "view": current.get("view", {}),
                "games": games,
            },
        }

    # ---- experiments ----

    def experiments(self, query: Mapping[str, str]) -> Json:
        return self.jobs.listing()

    def experiment_run(self, body: Json) -> Json:
        return self.jobs.start(str(body.get("name")))

    def experiment_cancel(self, body: Json) -> Json:
        return self.jobs.cancel()

    def experiment_output(self, query: Mapping[str, str]) -> Json:
        return self.jobs.output(query_int(query, "offset") or 0)

    def experiment_results(self, query: Mapping[str, str]) -> Json:
        return self.jobs.results(query.get("name", ""))

    # ---- live experiments (ui/live.py) ----

    def live_list(self, query: Mapping[str, str]) -> Json:
        return live.listing()

    def live_run(self, query: Mapping[str, str]) -> Json:
        return live.run(dict(query))

    # ---- session files ----

    def save(self, query: Mapping[str, str]) -> Json:
        """Setup, seed and action log: enough to rebuild the same session. No keys."""
        with self.lock:
            session = self._require()
            log: list[Json] = []
            for entry in session.log:
                if isinstance(entry, Change):
                    log.append(
                        {
                            "type": "change",
                            "events": to_jsonable(entry.events),
                            "grouped": entry.grouped,
                            "t_apply": entry.t_apply,
                        }
                    )
                else:
                    log.append(
                        {
                            "type": "send",
                            "sender": entry.sender,
                            "text": entry.text,
                            "queued_leavers": list(entry.queued_leavers),
                        }
                    )
            return {
                "version": SAVE_VERSION,
                "setup": session.setup.to_json(),
                "log": log,
                "queue": to_jsonable(session.queue),
            }

    def load(self, body: Json) -> Json:
        if body.get("version") != SAVE_VERSION:
            raise ApiError("not a session file of this version")
        setup, log, queue = body.get("setup"), body.get("log"), body.get("queue", [])
        if not isinstance(setup, dict) or not isinstance(log, list):
            raise ApiError("the file needs a setup and a log")
        session = self._start(Setup.from_json(setup))
        for entry in log:
            if not isinstance(entry, dict):
                raise ApiError("each log entry must be an object")
            if entry.get("type") == "change":
                session.apply_change(
                    Change(
                        self._saved_events(entry.get("events")),
                        require_bool(entry, "grouped"),
                        require_number(entry, "t_apply"),
                    )
                )
            elif entry.get("type") == "send":
                leavers = entry.get("queued_leavers", [])
                if not isinstance(leavers, list):
                    raise ApiError("queued_leavers must be a list")
                session.send(
                    MemberId(require_int(entry, "sender", 1, MAX_SEED)),
                    str(entry.get("text", "")),
                    tuple(
                        MemberId(require_int({"m": m}, "m", 1, MAX_SEED))
                        for m in leavers
                    ),
                )
            else:
                raise ApiError("unknown log entry")
        if queue:
            clock = session.clock
            session.add_to_queue(self._saved_events(queue))
            session.clock = max(clock, *(e.time + 1 for e in session.queue))
        return self._use(session)

    def _saved_events(self, items: object) -> tuple[Event, ...]:
        if not isinstance(items, list) or not 0 < len(items) <= MAX_MEMBERS:
            raise ApiError("events must be a non-empty list")
        kinds = tuple(k.value for k in EventKind)
        events = []
        for item in items:
            if not isinstance(item, dict):
                raise ApiError("each event must be an object")
            events.append(
                Event(
                    require_int(item, "seq", 0, MAX_SEED),
                    EventKind(require_choice(item, "kind", kinds, "")),
                    MemberId(require_int(item, "member", 1, MAX_SEED)),
                    require_number(item, "time"),
                )
            )
        return tuple(events)

    # ---- random churn ----

    def churn(self, body: Json) -> Json:
        """Plans random events from workload.py, on a group that has none yet."""
        from scalable_group_rekeying import workload

        count = require_int(body, "events", 1, 200, 20)
        seed = require_int(body, "seed", 0, MAX_SEED, 1)
        interval = require_number(body, "interval")
        with self.lock:
            session = self._require()
            changed = bool(session.log or session.queue)
        if changed:  # random_events() assumes nobody has left yet
            session = self._start(session.setup)
        initial = sorted(session.members)
        events = workload.random_events(initial, count, seed)
        if interval > 0:
            batches = workload.batch_by_interval(initial, events, interval)
            plan = [Change(b.events, True, b.t_apply) for b in batches]
        else:
            plan = [Change((e,), False, e.time) for e in events]
        with self.lock:
            session.churn = plan
            session.churn_total = len(plan)
            return {**self._use(session), "reset": changed}

    def churn_step(self, body: Json) -> Json:
        with self.lock:
            session = self._require()
            if not session.churn:
                raise ApiError("no churn events left")
            change = session.churn.pop(0)
            try:
                applied = session.apply_change(change)
            except Exception:
                session.churn.clear()  # the later events assume this one happened
                raise
            return {**views.state_json(session), "applied": applied}
