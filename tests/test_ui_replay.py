"""A session is its setup and log: replaying them gives the same transcript, and UI
messages disturb neither the transcript nor the verifier."""

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ui.session import Change, Session, plan_batches, replay

from scalable_group_rekeying.types import (
    Event,
    EventKind,
    MemberId,
)
from scalable_group_rekeying.verifier import Verifier
from test_ui_support import Client, running


@pytest.fixture
def client() -> Iterator[Client]:
    with running() as found:
        found.ok("/api/new", {"n": 5, "seed": 8})
        found.events(("join", 6))
        found.ok("/api/message", {"sender": 6, "text": "first"})
        found.events(("leave", 2), ("leave", 3), grouped=True)
        found.ok("/api/queue", {"events": [{"kind": "leave", "member": 4}]})
        found.ok("/api/queue", {"events": [{"kind": "rejoin", "member": 2}]})
        found.ok("/api/message", {"sender": 4, "text": "still here"})
        found.ok("/api/queue/apply", {"grouped": True})
        found.ok("/api/message", {"sender": 1, "text": "last"})
        found.ok("/api/queue", {"events": [{"kind": "join"}]})  # left queued
        yield found


def session_of(client: Client) -> Session:
    assert client.app.session is not None
    return client.app.session


def test_replay_gives_the_same_transcript(client: Client) -> None:
    session = session_of(client)
    live = session.simulator

    copy = replay(session.setup, session.log)

    assert len(live.epochs) == 6
    assert copy.transcript == live.transcript
    assert copy.epochs == live.epochs
    assert [copy.scheme.keyring(m).history for m in session.ever] == [
        live.scheme.keyring(m).history for m in session.ever
    ]


def test_replay_can_stop_at_an_epoch(client: Client) -> None:
    session = session_of(client)

    copy = replay(session.setup, session.log, upto=2)

    assert copy.epochs == session.simulator.epochs[:3]


def test_a_past_view_matches_what_it_showed_then() -> None:
    with running() as client:
        client.ok("/api/new", {"n": 4, "seed": 3})
        then = client.ok("/api/snapshot?viewer=2")
        client.events(("join", 5))
        client.events(("leave", 1))

        later = client.ok("/api/snapshot?viewer=2&epoch=0")

        assert later["replayed"] is True
        assert later["snapshot"] == then["snapshot"]


def test_saving_and_loading_replays_exactly(client: Client) -> None:
    saved = client.ok("/api/save")
    before = session_of(client)
    state = client.ok("/api/state")

    loaded = client.ok("/api/load", saved)

    after = session_of(client)
    assert after is not before
    assert after.simulator.transcript == before.simulator.transcript
    assert after.simulator.epochs == before.simulator.epochs
    assert after.queue == before.queue
    assert loaded["timeline"] == state["timeline"]
    # UI messages are sealed with fresh random nonces, so only their bytes differ
    for old, new in zip(state["messages"], loaded["messages"], strict=True):
        assert {**old, "blob": ""} == {**new, "blob": ""}
    assert client.ok("/api/save") == saved
    # the loaded session goes on like the original
    assert client.ok("/api/queue/apply", {"grouped": False})["session"]["epoch"] == 6


@pytest.mark.parametrize(
    "change",
    [
        {"version": 2},
        {"setup": {"scheme": "other"}},
        {"setup": None},
        {"log": "x"},
        {"log": [{"type": "run"}]},
        {"log": [{"type": "change", "events": [], "grouped": False, "t_apply": 0}]},
        {
            "log": [
                {
                    "type": "change",
                    "events": [{"seq": 5, "kind": "leave", "member": 99, "time": 0}],
                    "grouped": False,
                    "t_apply": 0,
                }
            ]
        },
        {"log": [{"type": "send", "sender": 99, "text": "x"}]},
    ],
)
def test_a_bad_session_file_is_refused(
    client: Client, change: dict[str, object]
) -> None:
    saved = client.ok("/api/save")
    before = session_of(client)

    status, answer = client.post("/api/load", {**saved, **change})

    assert status == 400, answer
    assert session_of(client) is before


def test_ui_messages_do_not_disturb_the_verifier(client: Client) -> None:
    session = session_of(client)
    simulator = session.simulator

    for number in range(5):
        client.ok("/api/message", {"sender": 1, "text": f"more {number}"})

    assert len(session.messages) == 8
    assert [d.epoch for d in simulator.transcript.data] == list(range(6))
    verifier = Verifier()
    verifier.check_history(simulator.scheme, simulator.transcript, simulator.epochs)
    assert verifier.violations == set()
    assert client.ok("/api/state")["verifier"]["status"] == "pass"
    # no randomness was drawn from the scheme: a replay skips the messages and the
    # next batch still comes out the same
    client.events(("leave", 5))
    assert replay(session.setup, session.log).transcript == simulator.transcript


def test_each_message_gets_its_own_nonce(client: Client) -> None:
    for _ in range(3):
        client.ok("/api/message", {"sender": 1, "text": "same text"})
    session = session_of(client)

    used = [message.blob[:12] for message in session.messages]
    used += [data.blob[:12] for data in session.simulator.transcript.data]

    assert len(set(used)) == len(used)


@pytest.mark.parametrize(
    ("grouped", "supported", "sizes"),
    [
        (True, True, [3]),
        (True, False, [1, 1, 1]),
        (False, True, [1, 1, 1]),
        (False, False, [1, 1, 1]),
    ],
)
def test_how_a_change_is_split_into_batches(
    grouped: bool, supported: bool, sizes: list[int]
) -> None:
    events = tuple(
        Event(i, EventKind.LEAVE, MemberId(i + 1), float(i)) for i in range(3)
    )

    batches = plan_batches(Change(events, grouped, 5.0), supported)

    assert [len(b.events) for b in batches] == sizes
    assert {b.t_apply for b in batches} == {5.0}
