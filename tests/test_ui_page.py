"""The page, without a browser: script syntax, tree layout, and how Star and LKH data
would be shown. The stubs send nothing yet, so those parts use static snapshots
(ui/fixtures/) and wraps built by hand with the core's crypto functions."""

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ui import views
from ui.access import Access, parse_spec
from ui.session import Frozen

from scalable_group_rekeying.crypto import seal, wrap, wrap_context
from scalable_group_rekeying.scheme import make_scheme
from scalable_group_rekeying.types import (
    DH_TOY,
    Batch,
    DataMessage,
    Epoch,
    EpochRecord,
    Event,
    EventKind,
    KeyRef,
    KeyRing,
    MemberId,
    RekeyMessage,
    Wrap,
    to_jsonable,
)

UI = Path(views.__file__).parent
STATIC = UI / "static"
FIXTURES = UI / "fixtures"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


@needs_node
@pytest.mark.parametrize(
    "script", sorted(STATIC.rglob("*.js")), ids=lambda path: path.name
)
def test_scripts_have_valid_syntax(script: Path) -> None:
    assert NODE is not None
    result = subprocess.run(
        [NODE, "--check", str(script)], capture_output=True, text=True
    )

    assert result.returncode == 0, result.stderr


def test_the_page_works_offline() -> None:
    """No script, style sheet, font or picture comes from another machine."""
    for path in STATIC.rglob("*"):
        if path.suffix not in (".html", ".css", ".js"):
            continue
        text = path.read_text().replace("http://www.w3.org/2000/svg", "")
        for bad in ("http://", "https://", "@import", "innerHTML", "eval("):
            assert bad not in text, (path.name, bad)


def test_every_script_import_exists() -> None:
    for path in STATIC.rglob("*.js"):
        for line in path.read_text().splitlines():
            if line.startswith("import ") and ' from "' in line:
                target = line.split(' from "')[1].split('"')[0]
                assert (path.parent / target).resolve().is_file(), (path.name, line)


# ---------- tree layout ----------


def lay_out(snapshot: dict[str, Any], options: str) -> Any:
    """Runs layout.js on a snapshot."""
    assert NODE is not None
    program = f"""
        import {{ layout }} from {json.dumps((STATIC / "js/layout.js").as_uri())};
        const snapshot = {json.dumps(snapshot)};
        const drawn = layout(snapshot, {options});
        console.log(JSON.stringify({{
          items: drawn.items.map((i) => ({{
            key: i.key, type: i.type, x: i.x, y: i.y, count: i.count,
          }})),
          edges: drawn.edges.length,
          where: [...drawn.where],
        }}));
    """
    result = subprocess.run(
        [NODE, "--input-type=module", "-e", program], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / f"{name}_snapshot.json").read_text())


def real_tgdh() -> Any:
    scheme = make_scheme("tgdh")
    scheme.init([MemberId(m) for m in range(1, 41)])
    return to_jsonable(scheme.snapshot(MemberId(3)))


@pytest.mark.parametrize("name", ["star", "lkh"])
def test_fixtures_have_the_shape_of_a_real_snapshot(name: str) -> None:
    real = real_tgdh()
    data = fixture(name)

    assert set(data) == set(real)
    assert all(set(node) == set(real["nodes"][0]) for node in data["nodes"])
    ids = {node["id"] for node in data["nodes"]}
    for node in data["nodes"]:
        assert set(node["children"]) <= ids
        if node["children"]:
            below = [n for n in data["nodes"] if n["parent"] == node["id"]]
            assert node["size"] == sum(n["size"] for n in below)


@needs_node
@pytest.mark.parametrize("name", ["star", "lkh", "tgdh"])
def test_large_trees_collapse_and_every_node_stays_findable(name: str) -> None:
    data = real_tgdh() if name == "tgdh" else fixture(name)

    drawn = lay_out(data, "{ budget: 12 }")

    leaves = [i for i in drawn["items"] if i["type"] != "node"]
    assert 1 < len(leaves) <= 16
    assert len({(i["x"], i["y"]) for i in drawn["items"]}) == len(drawn["items"])
    assert drawn["edges"] == len(drawn["items"]) - 1
    keys = {i["key"] for i in drawn["items"]}
    where = dict(drawn["where"])
    assert set(where) == {n["id"] for n in data["nodes"]}
    assert set(where.values()) <= keys
    # every member is drawn or counted in a collapsed item
    assert sum(i["count"] for i in leaves) == len(data["members"])


@needs_node
@pytest.mark.parametrize("name", ["star", "lkh", "tgdh"])
def test_the_highlighted_member_stays_visible(name: str) -> None:
    data = real_tgdh() if name == "tgdh" else fixture(name)
    member = data["members"][-2]
    leaf = next(n["id"] for n in data["nodes"] if n["member"] == member)

    drawn = lay_out(data, f"{{ budget: 6, focus: [{leaf}] }}")

    assert dict(drawn["where"])[leaf] == f"n{leaf}"


@needs_node
def test_a_node_can_be_closed_and_opened_by_hand() -> None:
    data = fixture("lkh")

    closed = lay_out(data, "{ toggled: new Map([[0, false]]) }")
    opened = lay_out(
        data,
        "{ budget: 4, toggled: new Map("
        + json.dumps([[n["id"], True] for n in data["nodes"] if n["children"]])
        + ") }",
    )

    assert [i["type"] for i in closed["items"]] == ["collapsed"]
    assert len(opened["items"]) == len(data["nodes"])


# ---------- wraps (Star and LKH) ----------

CONTROLLER_KEY = bytes([1]) * 32  # a member's individual key
OTHER_KEY = bytes([2]) * 32
NEW_KEY = bytes([3]) * 32


def wrapped_group() -> tuple[Frozen, RekeyMessage]:
    """One epoch in which a new key is wrapped under u1's key, built by hand. u2 holds
    a key that opens nothing. No scheme is involved."""
    epoch = Epoch(0)
    wrapper, payload = KeyRef(1, 0), KeyRef(0, 0)
    blob = wrap(
        CONTROLLER_KEY,
        NEW_KEY,
        wrap_context(wrapper, (payload,), epoch),
        bytes(12),
    )
    message = RekeyMessage(epoch, None, wraps=(Wrap(wrapper, (payload,), blob),))
    rings = {MemberId(1): KeyRing(MemberId(1)), MemberId(2): KeyRing(MemberId(2))}
    rings[MemberId(1)].learn(wrapper, CONTROLLER_KEY, epoch)
    rings[MemberId(1)].learn(payload, NEW_KEY, epoch)
    rings[MemberId(2)].learn(KeyRef(2, 0), OTHER_KEY, epoch)
    batch = Batch((Event(0, EventKind.JOIN, MemberId(1)),), 0.0)
    record = EpochRecord(epoch, batch, frozenset({MemberId(1)}), payload, NEW_KEY)
    probe = DataMessage(epoch, seal(NEW_KEY, b"probe", epoch, bytes([9]) * 12))
    frozen = Frozen(1, 0, DH_TOY, (message,), (probe,), (record,), rings)
    return frozen, message


@pytest.mark.parametrize("reveal", [True, False])
def test_a_wrap_shows_who_opens_it(reveal: bool) -> None:
    frozen, message = wrapped_group()
    access = Access()
    shown = {}
    for viewer in ("1", "2"):
        spec = parse_spec(viewer, frozen)
        keys = access.closure(spec, frozen)
        refs = views.named_refs(spec, frozen, keys)
        knowledge = views.Knowledge(keys, refs, reveal)
        shown[viewer] = views.message_json(
            0, message, frozen.records[0].batch, make_scheme("lkh"), knowledge
        )

    opened = shown["1"]["wraps"][0]["opened"]
    assert shown["2"]["wraps"][0]["opened"] is None
    assert opened["payloads"][0]["ref"] == {"node": 0, "version": 0}
    assert opened["key"]["fp"] == views.fingerprint(CONTROLLER_KEY)
    assert ("value" in opened["key"]) == reveal
    text = json.dumps(shown)
    assert (NEW_KEY.hex() in text) == reveal
    assert OTHER_KEY.hex() not in text


def test_the_walkthrough_lists_the_wraps_a_perspective_opens() -> None:
    frozen, _ = wrapped_group()
    access = Access()

    for viewer, count in (("1", 1), ("2", 0), ("eve", 0)):
        spec = parse_spec(viewer, frozen)
        keys = access.closure(spec, frozen)
        refs = views.named_refs(spec, frozen, keys)
        steps = views.walkthrough(frozen, views.Knowledge(keys, refs, True))

        assert len(steps) == count
        assert all(step["type"] == "unwrap" for step in steps)
    assert access.readable_epochs(parse_spec("1", frozen), frozen)[0]["readable"]
    assert not access.readable_epochs(parse_spec("2", frozen), frozen)[0]["readable"]
