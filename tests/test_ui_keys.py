"""What leaves the server: no key while reveal is off, only the chosen perspective's
values while it is on, and never a signing key."""

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scalable_group_rekeying.crypto import key_to_int
from scalable_group_rekeying.types import MemberId
from scalable_group_rekeying.verifier import closure
from test_ui_support import Client, running


@pytest.fixture(params=["toy", "toy-faulty"])
def client(request: pytest.FixtureRequest) -> Iterator[Client]:
    fault = "no_sponsor_refresh" if request.param == "toy-faulty" else "none"
    with running() as found:
        found.ok("/api/new", {"n": 5, "seed": 21, "fault": fault})
        found.events(("join", 6))
        found.events(("leave", 6))
        found.events(("leave", 2))
        found.events(("rejoin", 6))
        found.ok("/api/message", {"sender": 1, "text": "hello"})
        found.bodies.clear()
        yield found


def people(client: Client) -> list[int]:
    session = client.app.session
    assert session is not None
    return sorted(session.ever)


def secrets_of(client: Client) -> tuple[set[bytes], set[bytes], set[bytes]]:
    """The ring values, group keys and signing keys of the session."""
    session = client.app.session
    assert session is not None
    scheme = session.simulator.scheme
    rings = {a.key for m in session.ever for a in scheme.keyring(m).history}
    group = {record.group_key for record in session.simulator.epochs}
    signing = set(scheme._signing_keys.values())
    assert len(signing) > len(session.ever)  # the controller's too
    return rings, group, signing


def forms(value: bytes) -> set[str]:
    """The ways a key could show up in a response."""
    shown = {value.hex(), value.hex().upper()}
    shown.add(value.lstrip(b"\0").hex())
    shown.add(str(key_to_int(value)))
    return shown


def found_in(texts: list[str], values: set[bytes]) -> set[bytes]:
    joined = "\n".join(texts)
    return {value for value in values if any(f in joined for f in forms(value))}


def queries(client: Client, reveal: str) -> list[str]:
    session = client.app.session
    assert session is not None
    former = sorted(session.ever - session.members)
    viewers = [str(m) for m in people(client)]
    viewers += ["eve", "epoch:0", "all", "pool:" + ",".join(map(str, former))]
    paths = ["/api/state", "/api/compare", "/api/save", "/api/meta"]
    for epoch in range(session.epoch + 1):
        paths.append(f"/api/snapshot?epoch={epoch}")
        paths.append(f"/api/messages?epoch={epoch}{reveal}")
        for viewer in viewers:
            paths.append(f"/api/perspective?viewer={viewer}&epoch={epoch}{reveal}")
            paths.append(f"/api/messages?epoch={epoch}&viewer={viewer}{reveal}")
            paths.append(f"/api/snapshot?epoch={epoch}&viewer={viewer}{reveal}")
    paths += [f"/api/access?viewer={v}{reveal}" for v in viewers if v != "all"]
    return paths


@pytest.mark.parametrize("reveal", ["", "&reveal=0", "&reveal=true"])
def test_no_key_leaves_the_server_while_reveal_is_off(
    client: Client, reveal: str
) -> None:
    for path in queries(client, reveal):
        client.ok(path)
    # actions and errors answer too
    client.ok("/api/message", {"sender": 3, "text": "again"})
    client.ok("/api/preview", {"events": [{"kind": "leave", "member": 3}]})
    client.ok("/api/queue", {"events": [{"kind": "leave", "member": 3}]})
    client.ok("/api/queue/apply", {"grouped": True})
    client.post("/api/event", {"events": [{"kind": "leave", "member": 3}]})
    client.ok("/api/verifier/run", {})
    for game in (
        {"name": "collusion", "coalition": [2, 3]},
        {"name": "forged_rekey", "attacker": 1, "victim": 4},
        {"name": "leaked_key", "epoch": 1},
    ):
        client.ok("/api/game", game)
    client.ok("/api/state")

    rings, group, signing = secrets_of(client)
    assert found_in(client.bodies, rings | group | signing) == set()


def test_no_key_in_scenarios_faults_and_loading() -> None:
    secrets: set[bytes] = set()
    with running() as client:
        listed = client.ok("/api/scenarios")["scenarios"]
        for scenario in listed:
            for step in range(scenario["steps"]):
                client.ok("/api/scenario", {"id": scenario["id"], "step": step})
                rings, group, signing = secrets_of(client)
                secrets |= rings | group | signing
        client.ok("/api/new", {"scheme": "tgdh"})  # the faults below are TGDH's
        for fault in ("no_sponsor_refresh", "stale_key_reuse"):
            client.ok("/api/fault", {"fault": fault})
            rings, group, signing = secrets_of(client)
            secrets |= rings | group | signing
        client.ok("/api/load", client.ok("/api/save"))

        assert listed
        assert found_in(client.bodies, secrets) == set()


@pytest.mark.parametrize("viewer", ["1", "2", "6", "eve", "epoch:0", "pool:2"])
def test_reveal_sends_only_the_chosen_perspectives_values(
    client: Client, viewer: str
) -> None:
    session = client.app.session
    assert session is not None
    rings, group, signing = secrets_of(client)
    scheme = session.simulator.scheme
    # what this perspective knows, worked out here from the core
    if viewer == "eve":
        known: set[bytes] = set()
    elif viewer == "epoch:0":
        known = {session.simulator.epochs[0].group_key}
    else:
        member = MemberId(int(viewer.removeprefix("pool:")))
        known = {a.key for a in scheme.keyring(member).history}
    allowed = set(closure(known, session.simulator.transcript, scheme.config.dh))

    answer = client.ok(f"/api/perspective?viewer={viewer}&reveal=1")
    for epoch in range(session.epoch + 1):
        client.ok(f"/api/messages?epoch={epoch}&viewer={viewer}&reveal=1")
        client.ok(f"/api/perspective?viewer={viewer}&epoch={epoch}&reveal=1")

    others = (rings | group) - allowed
    assert others  # there is something that must stay hidden
    assert found_in(client.bodies, others) == set()
    assert found_in(client.bodies, signing) == set()
    # and its own values are really there, marked as given or derived
    assert found_in(client.bodies, known) == known
    shown = {row["value"] for row in answer["given"] + answer["derived"]}
    assert shown == {value.hex() for value in allowed}
    assert {row["value"] for row in answer["given"]} == {v.hex() for v in known}


def test_the_all_knowing_view_gets_everything_but_signing_keys(
    client: Client,
) -> None:
    rings, group, signing = secrets_of(client)

    for path in queries(client, "&reveal=1"):
        if "viewer=all" in path:
            client.ok(path)

    assert found_in(client.bodies, rings | group) == rings | group
    assert found_in(client.bodies, signing) == set()


def test_never_a_signing_key(client: Client) -> None:
    for path in queries(client, "&reveal=1"):
        client.ok(path)

    _, _, signing = secrets_of(client)
    assert found_in(client.bodies, signing) == set()


def test_reveal_needs_a_perspective(client: Client) -> None:
    client.ok("/api/messages?epoch=1&reveal=1")
    client.ok("/api/state?reveal=1")
    client.ok("/api/snapshot?viewer=1&reveal=1")

    rings, group, signing = secrets_of(client)
    assert found_in(client.bodies, rings | group | signing) == set()
