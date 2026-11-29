"""The HTTP server: invalid actions, broken sessions, missing pieces and the checks
that keep other web pages out."""

import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ui import session as ui_session

from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.star import Star
from scalable_group_rekeying.tgdh import TGDH
from test_ui_support import Client, running


@pytest.fixture
def client() -> Iterator[Client]:
    with running() as found:
        found.ok("/api/new", {"scheme": "tgdh", "n": 4, "seed": 1})
        yield found


def fail(*args: object, **kwargs: object) -> None:
    raise RuntimeError("injected failure")


def missing(*args: object, **kwargs: object) -> None:
    raise NotImplementedError


# ---------- the page ----------


def test_serves_the_page_and_nothing_else(client: Client) -> None:
    status, page = client.request("GET", "/")
    assert status == 200 and "Group rekeying" in page
    assert client.request("GET", "/js/main.js")[0] == 200
    for path in ("/package.json", "/../session.py", "/js/../../NOTES.md", "/api"):
        assert client.request("GET", path)[0] == 404, path


def test_only_answers_to_local_names(client: Client) -> None:
    status, _ = client.request("GET", "/api/state", headers={"Host": "example.com"})
    assert status == 403
    port = client.server.server_address[1]
    status, _ = client.request(
        "GET", "/api/state", headers={"Host": f"localhost:{port}"}
    )
    assert status == 200
    assert client.server.server_address[0] == "127.0.0.1"


@pytest.mark.parametrize(
    ("headers", "body", "expected"),
    [
        ({"Content-Type": "text/plain"}, b"{}", 415),
        (
            {"Content-Type": "application/json", "Origin": "http://example.com"},
            b"{}",
            403,
        ),
        ({"Content-Type": "application/json"}, b"{not json", 400),
        ({"Content-Type": "application/json"}, b"[1, 2]", 400),
        ({"Content-Type": "application/json", "Content-Length": "99999999"}, b"", 400),
    ],
)
def test_refuses_bad_posts(
    client: Client, headers: dict[str, str], body: bytes, expected: int
) -> None:
    assert client.request("POST", "/api/reset", body, headers)[0] == expected
    assert client.ok("/api/state")["session"]["id"] == 1  # nothing happened


def test_unknown_routes(client: Client) -> None:
    assert client.get("/api/nothing")[0] == 404
    assert client.get("/api/reset")[0] == 404  # a POST route
    assert client.post("/api/state")[0] == 404


def test_actions_need_a_group() -> None:
    with running() as empty:
        assert empty.ok("/api/state") == {"session": None}
        for path in ("/api/snapshot", "/api/compare", "/api/save"):
            assert empty.get(path)[0] == 409, path
        assert empty.post("/api/event", {"events": []})[0] == 409


# ---------- invalid actions ----------


@pytest.mark.parametrize(
    "body",
    [
        {"events": [{"kind": "leave", "member": 9}]},  # never joined
        {"events": [{"kind": "rejoin", "member": 9}]},
        {"events": [{"kind": "rejoin", "member": 2}]},  # still a member
        {"events": [{"kind": "join", "member": 2}]},  # id in use
        {"events": [{"kind": "leave", "member": 0}]},
        {"events": [{"kind": "leave", "member": "2"}]},
        {"events": [{"kind": "leave", "member": True}]},
        {"events": [{"kind": "leave"}]},
        {"events": [{"kind": "refresh", "member": 2}]},
        {"events": ["leave"]},
        {"events": []},
        {"events": "leave"},
        {},
        {"events": [{"kind": "leave", "member": 2}], "grouped": "yes"},
    ],
)
def test_invalid_events_change_nothing(client: Client, body: dict[str, Any]) -> None:
    status, answer = client.post("/api/event", body)

    assert status == 400, answer
    assert answer["error"]
    state = client.ok("/api/state")
    assert state["session"]["epoch"] == 0 and state["session"]["broken"] is None


def test_the_last_member_cannot_leave() -> None:
    with running() as client:
        client.ok("/api/new", {"n": 1})
        status, answer = client.post(
            "/api/event", {"events": [{"kind": "leave", "member": 1}]}
        )

    assert status == 400 and "must remain" in answer["error"]


def test_one_event_may_be_sent_on_its_own(client: Client) -> None:
    state = client.ok("/api/event", {"kind": "leave", "member": 4})

    assert state["session"]["members"] == [1, 2, 3]
    assert client.post("/api/event", {"kind": "leave", "member": 4})[0] == 400


def test_former_ids_are_never_given_to_a_new_person(client: Client) -> None:
    client.events(("leave", 4))
    state = client.ok("/api/event", {"events": [{"kind": "join"}]})

    assert state["session"]["members"] == [1, 2, 3, 5]
    assert state["session"]["former"] == [4]
    assert (
        client.post("/api/event", {"events": [{"kind": "join", "member": 4}]})[0] == 400
    )


def test_a_bulk_action_that_fails_halfway_keeps_what_was_applied(
    client: Client,
) -> None:
    body = {
        "events": [
            {"kind": "leave", "member": 1},
            {"kind": "leave", "member": 9},
            {"kind": "leave", "member": 2},
        ],
        "grouped": False,
    }

    status, answer = client.post("/api/event", body)

    assert status == 400 and answer["error"].startswith("applied 1 of 3")
    assert answer["state"]["session"]["epoch"] == 1
    assert answer["state"]["session"]["members"] == [2, 3, 4]
    assert answer["state"]["session"]["broken"] is None


def test_one_batch_is_applied_one_at_a_time_without_batch_support(
    client: Client,
) -> None:
    state = client.events(("leave", 1), ("leave", 2), grouped=True)

    assert state["applied"] == 2
    assert [t["mode"] for t in state["timeline"][1:]] == [
        "one at a time (scheme cannot batch)"
    ] * 2


@pytest.mark.parametrize(
    "setup",
    [
        {"scheme": "other"},
        {"n": 0},
        {"n": 1025},
        {"n": 2.5},
        {"seed": -1},
        {"degree": 1},
        {"degree": 9},
        {"group": "1024"},
        {"sign": "no"},
        {"fault": "wrap_under_departed"},  # TGDH does not support it
        {"fault": "other"},
        {"scheme": "lkh", "fault": "no_sponsor_refresh"},
    ],
)
def test_invalid_setups_keep_the_old_group(
    client: Client, setup: dict[str, Any]
) -> None:
    assert client.post("/api/new", setup)[0] == 400
    assert client.ok("/api/state")["session"]["id"] == 1


def test_the_member_limit_holds_for_joins_too(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ui_session, "TGDH_MAX", 5)
    client.ok("/api/event", {"events": [{"kind": "join"}]})

    status, answer = client.post("/api/event", {"events": [{"kind": "join"}]})

    assert status == 400 and "limited to 5" in answer["error"]
    assert answer["state"]["session"]["epoch"] == 1


def test_large_tgdh_groups_are_warned_about(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ui import views

    monkeypatch.setattr(views, "TGDH_WARN", 4)
    state = client.ok("/api/event", {"events": [{"kind": "join"}]})

    assert "More than 4 TGDH members" in state["session"]["warnings"][0]


@pytest.mark.parametrize(
    "path",
    [
        "/api/snapshot?epoch=1",
        "/api/snapshot?epoch=-1",
        "/api/snapshot?epoch=x",
        "/api/snapshot?viewer=9",
        "/api/messages?epoch=3",
        "/api/messages?viewer=nobody",
        "/api/perspective?viewer=epoch:5",
        "/api/perspective?viewer=pool:1",  # a current member
        "/api/perspective?viewer=pool:",
        "/api/access?viewer=all",
        "/api/access?viewer=0",
    ],
)
def test_invalid_queries(client: Client, path: str) -> None:
    status, answer = client.get(path)

    assert status == 400 and answer["error"], (path, answer)


@pytest.mark.parametrize(
    "body",
    [
        {"sender": 9, "text": "x"},
        {"sender": 1, "text": ""},
        {"sender": 1, "text": "x" * 501},
        {"sender": 1},
        {"text": "x"},
    ],
)
def test_invalid_messages(client: Client, body: dict[str, Any]) -> None:
    assert client.post("/api/message", body)[0] == 400
    assert client.ok("/api/state")["messages"] == []


# ---------- broken sessions and missing pieces ----------


def test_an_action_that_fails_halfway_breaks_the_session(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    client.events(("leave", 4))
    monkeypatch.setattr(TGDH, "_publish_sponsor", fail)

    status, answer = client.post("/api/event", {"events": [{"kind": "join"}]})

    assert status == 500
    assert "injected failure" in answer["state"]["session"]["broken"]
    # nothing may change it any more
    for path, body in (
        ("/api/event", {"events": [{"kind": "join"}]}),
        ("/api/message", {"sender": 1, "text": "x"}),
        ("/api/queue", {"events": [{"kind": "join"}]}),
    ):
        assert client.post(path, body)[0] == 409, path
    # what was recorded can still be looked at
    monkeypatch.undo()
    assert client.ok("/api/snapshot")["epoch"] == 1
    assert client.ok("/api/snapshot?viewer=1")["replayed"] is True
    assert client.ok("/api/perspective?viewer=1")["epoch"] == 1
    assert client.ok("/api/messages")["epoch"] == 1
    # and a reset starts again
    state = client.ok("/api/reset", {})
    assert state["session"]["broken"] is None and state["session"]["epoch"] == 0


def test_a_rejected_action_does_not_break_the_session(client: Client) -> None:
    client.post("/api/event", {"events": [{"kind": "leave", "member": 9}]})

    assert client.ok("/api/state")["session"]["broken"] is None
    assert client.events(("leave", 4))["session"]["epoch"] == 1


def test_an_unimplemented_step_is_reported_as_such(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(TGDH, "_apply", missing)

    status, answer = client.post("/api/event", {"events": [{"kind": "join"}]})

    assert status == 501 and answer["error"] == "not implemented yet"
    assert answer["state"]["session"]["broken"] is not None


def test_a_stub_scheme_shows_as_not_implemented(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Star, "members", missing)  # holds once star.py is written

    listed = {s["name"]: s for s in client.ok("/api/meta")["schemes"]}
    status, answer = client.post("/api/new", {"scheme": "star"})

    assert listed["star"]["implemented"] is False
    assert listed["tgdh"]["implemented"] is True
    assert listed["tgdh"]["supports_batch"] is False
    assert status == 501 and answer["error"] == "not implemented yet"
    assert client.ok("/api/state")["session"]["id"] == 1  # the group is still there


def test_one_broken_module_leaves_the_rest_usable(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unimportable(name: str, *args: Any) -> Any:
        if name == "lkh":
            raise ImportError("cannot import lkh")
        return make_scheme(name, *args)

    monkeypatch.setattr("ui.api.make_scheme", unimportable)

    listed = {s["name"]: s for s in client.ok("/api/meta")["schemes"]}

    assert listed["lkh"]["implemented"] is False and listed["lkh"]["error"]
    assert listed["tgdh"]["implemented"] is True


def test_a_missing_tree_view_does_not_stop_the_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(TGDH, "snapshot", missing)
    with running() as client:
        client.ok("/api/new", {"n": 3})
        client.events(("leave", 3))

        status, answer = client.get("/api/snapshot")

        assert status == 501 and "not implemented yet" in answer["error"]
        assert client.ok("/api/access?viewer=3")["readable"]


def test_unexpected_errors_do_not_leak_their_text(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    def leak(*args: object, **kwargs: object) -> None:
        raise KeyError("do not show this")

    monkeypatch.setattr(TGDH, "member_group_key", leak)

    status, answer = client.post("/api/message", {"sender": 1, "text": "x"})

    assert status == 500
    assert "do not show this" not in answer["error"]


def test_a_closed_connection_prints_nothing(
    client: Client, capsys: pytest.CaptureFixture[str]
) -> None:
    try:
        raise BrokenPipeError
    except BrokenPipeError:
        client.server.handle_error(None, ("127.0.0.1", 1))

    assert capsys.readouterr().err == ""
