"""The features, through the API and against the real core."""

import json
import shutil
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ui import api as ui_api
from ui import session as ui_session
from ui.api import DATA_DIR, App
from ui.jobs import ROOT, Jobs, default_commands

from scalable_group_rekeying import workload
from scalable_group_rekeying.lkh import LKH
from scalable_group_rekeying.star import Star
from scalable_group_rekeying.types import (
    Batch,
    Event,
    EventKind,
    MemberId,
)
from test_ui_support import Client, running


@pytest.fixture
def client() -> Iterator[Client]:
    with running() as found:
        found.ok("/api/new", {"n": 4, "seed": 5})
        yield found


def wait_until(done: Callable[[], bool], seconds: float = 30) -> None:
    end = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.02)


def readable(client: Client, viewer: str) -> list[int]:
    answer = client.ok(f"/api/access?viewer={viewer}")
    return [row["epoch"] for row in answer["readable"] if row["readable"]]


# ---------- tree, timeline and messages ----------


def test_the_timeline_carries_the_cores_costs(client: Client) -> None:
    state = client.events(("join", 5))

    session = client.app.session
    assert session is not None
    entry = state["timeline"][1]
    outcome = session.history[1].outcome
    assert entry["cost"]["bytes_on_wire"] == outcome.cost.bytes_on_wire
    assert entry["cost"]["modexp_serial"] == outcome.cost.modexp_serial
    listed = client.ok("/api/messages?epoch=1")["messages"]
    assert sum(m["size"] for m in listed) == outcome.cost.bytes_on_wire
    assert [m["sender"] for m in listed] == [m.sender for m in outcome.messages]
    assert all(m["signed"] and m["signature_valid"] for m in listed)


def test_the_tree_labels_what_tgdh_needs(client: Client) -> None:
    client.events(("join", 5))

    answer = client.ok("/api/snapshot?viewer=1")
    snapshot = answer["snapshot"]
    nodes = {n["id"]: n for n in snapshot["nodes"]}
    root = nodes[snapshot["root"]]

    # the root's fingerprint is of the root secret, not of the group key
    assert root["key_fp"] != answer["group"]["fp"]
    assert root["bk_fp"] is None
    assert any(n["is_sponsor"] for n in nodes.values())
    assert any(n["on_copath"] for n in nodes.values())
    assert any(n["held"] for n in nodes.values())
    entries = [
        entry
        for message in client.ok("/api/messages?epoch=0")["messages"]
        for entry in message["blinded"]
    ]
    assert all((e["member"] is None) == bool(e["children"]) for e in entries)
    assert [e["bk"] for e in entries if e["node"]["node"] == 6] == [""]


def test_init_sends_one_message_per_member(client: Client) -> None:
    assert len(client.ok("/api/messages?epoch=0")["messages"]) == 4


def test_unsigned_messages_are_shown_as_unsigned() -> None:
    with running() as client:
        client.ok("/api/new", {"n": 3, "sign": False})
        listed = client.ok("/api/messages?epoch=0")["messages"]

    assert all(not m["signed"] and m["signature_valid"] is None for m in listed)


# ---------- perspectives and access ----------


def test_who_can_read_which_epoch(client: Client) -> None:
    client.events(("join", 5))  # epoch 1
    client.events(("leave", 2))  # epoch 2
    client.events(("rejoin", 2))  # epoch 3

    assert readable(client, "1") == [0, 1, 2, 3]
    assert readable(client, "2") == [0, 1, 3]
    assert readable(client, "5") == [1, 2, 3]
    assert readable(client, "eve") == []


def test_a_perspective_shows_what_was_learned_and_held(client: Client) -> None:
    client.events(("leave", 4))

    member = client.ok("/api/perspective?viewer=1&reveal=1")
    former = client.ok("/api/perspective?viewer=4")
    eve = client.ok("/api/perspective?viewer=eve")

    assert {row["epoch"] for row in member["given"]} == {0, 1}
    assert member["held"] and member["copath"]
    steps = [s for s in member["walkthrough"] if s["type"] == "dh"]
    assert steps and all(s["parent_key"]["value"] for s in steps)
    assert former["title"] == "u4 (former member)" and former["held"] == []
    assert {m["epoch"] for m in former["received"]} == {0}
    assert eve["given"] == eve["derived"] == eve["held"] == []
    assert len(eve["received"]) == eve["network_messages"]


def test_the_adversary_builder(client: Client) -> None:
    client.events(("leave", 4))
    client.events(("leave", 3))
    client.events(("join", 5))

    one_key = client.ok("/api/perspective?viewer=epoch:1")
    pooled = client.ok("/api/perspective?viewer=pool:3,4")

    assert [r["epoch"] for r in one_key["readable"] if r["readable"]] == [1]
    assert [r["epoch"] for r in pooled["readable"] if r["readable"]] == [0, 1]
    # entitled where any one of them was a member, and nowhere else
    assert [r["member"] for r in pooled["readable"]] == [True, True, False, False]
    # they reach nodes of the tree they were in, and none of today's
    assert pooled["held"] == []
    assert client.ok("/api/perspective?viewer=pool:3,4&epoch=0")["held"]


def test_a_queued_leaver_reads_until_the_rekey(client: Client) -> None:
    client.ok("/api/queue", {"events": [{"kind": "leave", "member": 3}]})
    assert client.ok("/api/state")["session"]["members"] == [1, 2, 3, 4]
    client.ok("/api/message", {"sender": 1, "text": "inside the window"})

    state = client.ok("/api/queue/apply", {"grouped": True})
    client.ok("/api/message", {"sender": 1, "text": "after the rekey"})
    rows = client.ok("/api/access?viewer=3")["messages"]

    assert state["queue"] == [] and state["session"]["former"] == [3]
    assert state["messages"][0]["queued_leavers"] == [3]
    assert [r["readable"] for r in rows] == [True, False]
    assert rows[0]["queued_leaver"] and rows[0]["member_at_send"]
    window = state["timeline"][1]
    assert window["t_apply"] > window["events"][0]["time"]


def test_events_that_could_not_be_applied_stay_queued(client: Client) -> None:
    for member in (3, 3):
        client.ok("/api/queue", {"events": [{"kind": "leave", "member": member}]})

    status, answer = client.post("/api/queue/apply", {"grouped": False})

    assert status == 400
    assert len(answer["state"]["queue"]) == 1
    assert answer["state"]["session"]["epoch"] == 1
    assert client.ok("/api/queue/clear", {})["queue"] == []


def test_queued_joins_get_distinct_ids(client: Client) -> None:
    for _ in range(2):
        client.ok("/api/queue", {"events": [{"kind": "join"}]})

    state = client.ok("/api/queue/apply", {"grouped": True})

    assert state["session"]["members"] == [1, 2, 3, 4, 5, 6]


def test_a_newcomer_cannot_read_older_messages(client: Client) -> None:
    client.ok("/api/message", {"sender": 1, "text": "old"})
    client.events(("join", 5))

    row = client.ok("/api/access?viewer=5")["messages"][0]

    assert not row["readable"] and not row["readable_at_send"]


# ---------- verifier ----------


def test_a_fault_is_reported_per_epoch() -> None:
    with running() as client:
        answer = client.ok("/api/fault", {"fault": "no_sponsor_refresh"})

    found = answer["verifier"]["violations"]
    assert answer["verifier"]["status"] == "fail"
    assert answer["session"]["setup"]["fault"] == "no_sponsor_refresh"
    assert {v["check"] for v in found} == {"key_reuse"}
    assert any(v["detail"] == "same group key as epoch 0" for v in found)
    assert found == sorted(found, key=lambda v: (v["epoch"], v["check"], v["detail"]))
    # neither TGDH fault lets anyone read with their own keys; a leaked key does
    result = answer["leak"]["runs"][0]["result"]
    assert result["adversary_won"] and result["epochs_broken"] == [2]


def test_stale_key_reuse_is_caught() -> None:
    with running() as client:
        answer = client.ok("/api/fault", {"fault": "stale_key_reuse"})

    assert {v["check"] for v in answer["verifier"]["violations"]} == {"key_reuse"}
    assert answer["leak"] is None


@pytest.mark.parametrize("fault", ["none", "skip_ancestor", "other"])
def test_only_supported_faults_can_be_run(client: Client, fault: str) -> None:
    assert client.post("/api/fault", {"fault": fault})[0] == 400
    assert client.ok("/api/state")["session"]["id"] == 1


def test_large_groups_check_the_history_on_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ui_session, "EVERY_EVENT_MAX", 4)
    with running() as client:
        client.ok("/api/new", {"n": 4})
        assert client.ok("/api/state")["verifier"]["status"] == "pass"

        later = client.events(("join", 5))["verifier"]
        assert later["status"] == "incomplete" and later["checked_through"] == 0

        client.ok("/api/verifier/run", {})
        assert client.app.check_thread is not None
        client.app.check_thread.join(30)
        checked = client.ok("/api/state")["verifier"]

    assert checked["status"] == "pass" and checked["checked_through"] == 1


def test_the_2048_bit_group_does_not_check_after_every_event() -> None:
    with running() as client:
        state = client.ok("/api/new", {"n": 2, "group": "2048"})

    assert state["verifier"]["every_event"] is False
    assert state["verifier"]["status"] == "incomplete"
    assert state["verifier"]["checked_through"] == -1


def test_a_background_check_does_not_race_later_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    release = threading.Event()
    real = ui_api.check_frozen

    def slow(frozen: Any) -> Any:
        assert release.wait(30)
        return real(frozen)

    monkeypatch.setattr(ui_session, "EVERY_EVENT_MAX", 0)
    monkeypatch.setattr(ui_api, "check_frozen", slow)
    with running() as client:
        client.ok("/api/new", {"n": 3, "fault": "no_sponsor_refresh"})
        client.events(("join", 4))
        assert client.ok("/api/verifier/run", {})["verifier"]["running"]
        assert client.post("/api/verifier/run")[0] == 409  # one at a time
        client.events(("leave", 4))  # the page is not blocked
        release.set()
        assert client.app.check_thread is not None
        client.app.check_thread.join(30)
        verifier = client.ok("/api/state")["verifier"]

    assert verifier["running"] is False
    assert verifier["checked_through"] == 1  # only what was frozen
    assert verifier["status"] == "fail"
    assert not any("epoch 0" in v["detail"] for v in verifier["violations"])


# ---------- games, comparison and batches ----------


def test_games_run_on_copies_with_signing_on_and_off(client: Client) -> None:
    client.events(("leave", 4))
    client.events(("leave", 3))
    before = client.ok("/api/save")
    transcript = client.app.session
    assert transcript is not None
    rekeys = list(transcript.simulator.transcript.rekeys)

    forged = client.ok(
        "/api/game", {"name": "forged_rekey", "attacker": 1, "victim": 2}
    )
    colluded = client.ok("/api/game", {"name": "collusion", "coalition": [3, 4]})
    leaked = client.ok("/api/game", {"name": "leaked_key", "epoch": 1})

    signed, unsigned = (run["result"] for run in forged["runs"])
    assert not signed["adversary_won"] and unsigned["adversary_won"]
    assert [run["sign"] for run in forged["runs"]] == [True, False]
    assert all(not r["result"]["adversary_won"] for r in colluded["runs"])
    assert all(not r["result"]["adversary_won"] for r in leaked["runs"])
    # the session was not touched
    assert client.ok("/api/save") == before
    assert transcript.simulator.transcript.rekeys == rekeys
    assert transcript.simulator.scheme.members() == {1, 2}


def test_a_game_that_cannot_be_played_says_why(client: Client) -> None:
    answer = client.ok("/api/game", {"name": "collusion", "coalition": [1]})

    assert all("needs a coalition" in run["error"] for run in answer["runs"])


@pytest.mark.parametrize(
    "game",
    [
        {"name": "replay"},
        {"name": "collusion"},
        {"name": "collusion", "coalition": []},
        {"name": "forged_rekey", "attacker": 1},
        {"name": "leaked_key"},
        {},
    ],
)
def test_bad_game_requests(client: Client, game: dict[str, Any]) -> None:
    assert client.post("/api/game", game)[0] == 400


def test_compare_shows_each_scheme_or_says_it_is_missing(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing(*args: object) -> None:
        raise NotImplementedError

    monkeypatch.setattr(Star, "members", missing)
    monkeypatch.setattr(LKH, "members", missing)
    client.events(("join", 5))
    client.events(("leave", 1), ("leave", 2), grouped=True)

    answer = client.ok("/api/compare")

    schemes = {s["scheme"]: s for s in answer["schemes"]}
    assert schemes["star"]["error"] == schemes["lkh"]["error"] == "not implemented yet"
    tgdh = schemes["tgdh"]
    assert answer["labels"] == ["join u5", "leave u1, leave u2"]
    assert [r["mode"] for r in tgdh["rows"]] == [
        "single event",
        "one at a time (scheme cannot batch)",
    ]
    session = client.app.session
    assert session is not None
    costs = [info.outcome.cost for info in session.history]
    assert tgdh["rows"][1]["cost"]["modexp_total"] == (
        costs[2].modexp_total + costs[3].modexp_total
    )
    assert tgdh["rows"][1]["cost"]["height"] == costs[3].height
    assert tgdh["init"]["bytes_on_wire"] == costs[0].bytes_on_wire
    assert tgdh["snapshot"]["epoch"] == 3
    assert answer["table"] == json.loads((DATA_DIR / "comparison.json").read_text())


def test_the_preview_matches_what_applying_costs(client: Client) -> None:
    events = [{"kind": "leave", "member": 1}, {"kind": "leave", "member": 2}]

    preview = client.ok("/api/preview", {"events": events})
    assert client.ok("/api/state")["session"]["epoch"] == 0  # nothing applied
    state = client.ok("/api/event", {"events": events, "grouped": False})

    assert preview["batch"] == {"error": "tgdh cannot batch events"}
    applied = [t["cost"] for t in state["timeline"][1:]]
    for name in ("bytes_on_wire", "modexp_total", "messages_multicast"):
        assert preview["single"]["cost"][name] == sum(c[name] for c in applied)


# ---------- experiments ----------


def test_the_experiment_list_is_fixed_and_exists() -> None:
    commands = default_commands()

    modules = {path.stem for path in (ROOT / "experiments").glob("exp*.py")}
    assert set(commands) == modules | {"run_all"}
    for name, command in commands.items():
        assert command == [sys.executable, "-u", "-m", f"experiments.{name}"]


def test_experiments_run_stream_output_and_can_be_cancelled(tmp_path: Path) -> None:
    jobs = Jobs(
        {
            "quick": [sys.executable, "-c", "print('one'); print('two')"],
            "slow": [
                sys.executable,
                "-u",
                "-c",
                "import time; print('started'); time.sleep(60)",
            ],
        },
        tmp_path,
    )
    with running(App(jobs=jobs)) as client:
        client.ok("/api/experiments/run", {"name": "quick"})
        wait_until(lambda: not client.ok("/api/experiments/output")["running"])
        output = client.ok("/api/experiments/output")
        assert output["lines"] == ["one", "two"] and output["returncode"] == 0
        assert client.ok("/api/experiments/output?offset=1")["lines"] == ["two"]

        client.ok("/api/experiments/run", {"name": "slow"})
        wait_until(lambda: client.ok("/api/experiments/output")["lines"] != [])
        assert client.post("/api/experiments/run", {"name": "quick"})[0] == 409
        client.ok("/api/experiments/cancel", {})
        wait_until(lambda: not client.ok("/api/experiments/output")["running"])
        stopped = client.ok("/api/experiments/output")
        assert stopped["cancelled"] and stopped["returncode"] != 0
        assert client.post("/api/experiments/cancel")[0] == 409

        # nothing but a name from the list is ever run
        for name in ("rm -rf /", "../quick", "", None):
            assert client.post("/api/experiments/run", {"name": name})[0] == 400


def test_result_files_come_with_the_time_they_were_written(tmp_path: Path) -> None:
    jobs = Jobs({"exp4_secrecy": ["true"], "exp1_scaling": ["true"]}, tmp_path)
    (tmp_path / "exp4_secrecy.json").write_text('[{"scheme": "tgdh"}]')
    with running(App(jobs=jobs)) as client:
        listed = client.ok("/api/experiments")["experiments"]
        found = client.ok("/api/experiments/results?name=exp4_secrecy")
        none = client.ok("/api/experiments/results?name=exp1_scaling")
        assert client.get("/api/experiments/results?name=../secret")[0] == 400

    assert found["rows"] == [{"scheme": "tgdh"}] and found["written"]
    assert none == {"name": "exp1_scaling", "rows": None}
    assert [bool(e["result"]) for e in listed] == [True, False]


# ---------- scenarios and data files ----------


def test_every_scenario_plays_to_the_end(client: Client) -> None:
    listed = client.ok("/api/scenarios")["scenarios"]

    assert len(listed) >= 6
    for scenario in listed:
        assert scenario["error"] is None
        for step in range(scenario["steps"]):
            answer = client.ok("/api/scenario", {"id": scenario["id"], "step": step})
            assert answer["scenario"]["caption"]
            for game in answer["scenario"]["games"]:
                assert all("result" in run for run in game["runs"])


def test_going_back_in_a_scenario_is_exact(client: Client) -> None:
    ask = {"id": "02-leaver-cannot-read", "step": 3}
    first = client.ok("/api/scenario", ask)
    client.ok("/api/scenario", {**ask, "step": 5})
    again = client.ok("/api/scenario", ask)

    assert again["timeline"] == first["timeline"]


def test_scenario_files_are_reread_and_broken_ones_reported(tmp_path: Path) -> None:
    shutil.copytree(DATA_DIR, tmp_path / "data")
    folder = tmp_path / "data" / "scenarios"
    (folder / "00-broken.json").write_text("{")
    (folder / "99-bad-action.json").write_text(
        json.dumps({"title": "x", "steps": [{"caption": "c", "actions": [{}]}]})
    )
    with running(App(tmp_path / "data")) as client:
        listed = client.ok("/api/scenarios")["scenarios"]
        assert listed[0]["error"] and listed[-1]["error"]
        assert client.post("/api/scenario", {"id": "00-broken"})[0] == 500
        assert client.post("/api/scenario", {"id": "nothing"})[0] == 404
        assert (
            client.post("/api/scenario", {"id": listed[1]["id"], "step": 99})[0] == 400
        )

        (folder / "00-broken.json").write_text(
            json.dumps({"title": "fixed", "steps": [{"caption": "now it works"}]})
        )
        assert client.ok("/api/scenarios")["scenarios"][0]["title"] == "fixed"


# ---------- random churn ----------

PLAN = (
    (EventKind.JOIN, 20),
    (EventKind.LEAVE, 2),
    (EventKind.LEAVE, 3),
    (EventKind.REJOIN, 2),
)


def written_events(
    initial: Sequence[MemberId], n_events: int, seed: int, *, rate: float = 1.0
) -> list[Event]:
    """Hand-written events in place of the workload stub."""
    return [
        Event(len(initial) + i, kind, MemberId(m), float(i + 1))
        for i, (kind, m) in enumerate(PLAN)
    ]


def paired(
    initial: Sequence[MemberId], events: Sequence[Event], interval: float
) -> list[Batch]:
    pairs = [tuple(events[i : i + 2]) for i in range(0, len(events), 2)]
    return [Batch(pair, pair[-1].time + interval) for pair in pairs]


def test_churn_says_when_the_workload_is_missing(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing(*args: object, **kwargs: object) -> None:
        raise NotImplementedError

    monkeypatch.setattr(workload, "random_events", missing)

    assert client.ok("/api/meta")["churn_implemented"] is False
    status, answer = client.post("/api/churn", {"events": 4})
    assert status == 501 and answer["error"] == "not implemented yet"


def test_churn_plays_the_workload_one_step_at_a_time(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(workload, "random_events", written_events)
    client.events(("leave", 4))  # churn starts again from a fresh group

    planned = client.ok("/api/churn", {"events": 4})
    assert planned["reset"] is True and planned["session"]["epoch"] == 0
    assert planned["churn"] == {"remaining": 4, "total": 4}
    for left in (3, 2, 1, 0):
        state = client.ok("/api/churn/step", {})
        assert state["churn"]["remaining"] == left

    assert state["session"]["members"] == [1, 2, 4, 20]
    assert client.post("/api/churn/step")[0] == 400
    # and the run replays like any other
    saved = client.ok("/api/save")
    assert client.ok("/api/load", saved)["timeline"] == state["timeline"]


def test_churn_in_intervals_uses_the_workloads_batches(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(workload, "random_events", written_events)
    monkeypatch.setattr(workload, "batch_by_interval", paired)

    planned = client.ok("/api/churn", {"events": 4, "interval": 2})
    state = client.ok("/api/churn/step", {})

    assert planned["churn"]["total"] == 2 and state["applied"] == 2
    assert [t["t_apply"] for t in state["timeline"][1:]] == [4.0, 4.0]
