# @Zeyad
"""The live experiments page: every experiment runs and gives steps the page can draw,
and the live runs agree with the full experiments and the verifier."""

import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from experiments.exp4_secrecy import EXPECTED
from experiments.exp7_leaked_key import EXPECTED as LEAK_EXPECTED
from ui import live
from ui.session import ApiError

from scalable_group_rekeying.types import Fault
from scalable_group_rekeying.verifier import Check


def _steps(**query: str) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = live.run(query)["steps"]
    return steps


def _trees(step: dict[str, Any]) -> list[dict[str, Any]]:
    return [t for p in step["panels"] for t in (p["before"], p["after"]) if t]


@pytest.mark.parametrize("number", range(1, 8))
def test_every_experiment_gives_drawable_steps(number: int) -> None:
    steps = _steps(id=str(number))
    assert len(steps) >= 3
    assert steps[-1]["label"] == "Result"
    for step in steps:
        assert step["label"] and step["caption"]
        assert step["panels"], "every step draws at least one group"
        for tree in _trees(step):
            ids = {n["id"] for n in tree["nodes"]}
            assert tree["root"] in ids
            for node in tree["nodes"]:
                assert set(node["children"]) <= ids
            for wrapper, payload in tree["wraps"]:
                assert {wrapper, payload} <= ids, "an arrow between drawn nodes"


def test_trees_carry_no_keys() -> None:
    for step in _steps(id="1"):
        for tree in _trees(step):
            assert all("key_fp" not in n for n in tree["nodes"])


def test_listing_names_seven_experiments_without_functions() -> None:
    listing = live.listing()
    assert [e["id"] for e in listing["experiments"]] == list(range(1, 8))
    assert all("run" not in e and e["setup"] for e in listing["experiments"])
    assert "none" in listing["faults"]["lkh"]


def test_a_leave_replaces_keys_and_a_join_shows_the_newcomer() -> None:
    steps = _steps(id="1")
    leave = next(s for s in steps if s["label"].endswith("leaves"))
    join = next(s for s in steps if s["label"].endswith("joins"))
    lkh_leave = leave["panels"][1]
    assert lkh_leave["leaving"] and lkh_leave["before"] is not None
    gone = lkh_leave["leaving"][0]
    assert gone not in [n["member"] for n in lkh_leave["after"]["nodes"]]
    assert any(n["changed"] for n in lkh_leave["after"]["nodes"])
    assert join["panels"][1]["joining"]


@pytest.mark.parametrize(
    ("scheme", "fault"),
    [(s, f) for s, faults in live.FAULTS.items() for f in faults],
)
def test_read_grid_agrees_with_the_verifier(scheme: str, fault: str) -> None:
    """Red cells appear exactly when experiment 4 expects a secrecy or reachability
    violation for this scheme and fault."""
    grid = _steps(id="4", scheme=scheme, fault=fault)[-1]["grid"]
    cells = {c for row in grid["rows"] for c in row["cells"]}
    expected = EXPECTED[(scheme, Fault(fault))]
    assert ("leak" in cells) == (Check.SECRECY in expected)
    assert ("lost" in cells) == (Check.REACHABILITY in expected)


def test_batching_rekeys_less_often() -> None:
    counts = {c["label"]: c for c in _steps(id="3")[-1]["counts"]}
    assert counts["rekeys"]["b"] < counts["rekeys"]["a"]
    assert counts["wraps"]["b"] < counts["wraps"]["a"]


def test_signatures_stop_every_forgery() -> None:
    on, off = (s["message"] for s in _steps(id="6", scheme="lkh")[1:3])
    assert on["signed"] and not on["accepted"]
    assert not off["signed"] and off["accepted"]


def test_tgdh_leaked_key_opens_nothing_else() -> None:
    rows = _steps(id="7", scheme="tgdh")[-1]["grid"]["rows"]
    assert all("leak" not in row["cells"] for row in rows)


@pytest.mark.parametrize(
    ("scheme", "fault"), sorted(LEAK_EXPECTED), ids=lambda v: str(v)
)
def test_leaked_key_agrees_with_experiment_7(scheme: str, fault: Fault) -> None:
    rows = _steps(id="7", scheme=scheme, fault=fault.value)[-1]["grid"]["rows"]
    leaks = any("leak" in row["cells"] for row in rows)
    assert leaks == LEAK_EXPECTED[scheme, fault]


def test_without_sponsor_refresh_e0_and_e2_open_each_other() -> None:
    steps = _steps(id="7", scheme="tgdh", fault="no_sponsor_refresh")
    rows = {row["label"]: row["cells"] for row in steps[-1]["grid"]["rows"]}
    opened = {
        label: [e for e, cell in enumerate(cells) if cell == "leak"]
        for label, cells in rows.items()
    }
    assert opened == {f"key of e{k}": [] for k in range(9)} | {
        "key of e0": [2],
        "key of e2": [0],
    }
    assert "e0 and e2" in steps[-1]["caption"]
    assert steps[-1]["tone"] == "bad"


@pytest.mark.parametrize(
    "query",
    [
        {"id": "8"},
        {"id": "x"},
        {"id": "5", "scheme": "rsa"},
        {"id": "4", "scheme": "lkh", "fault": "no_sponsor_refresh"},
        {"id": "7", "scheme": "star", "fault": "no_sponsor_refresh"},
        {"id": "7", "scheme": "tgdh", "fault": "nonsense"},
    ],
)
def test_bad_requests_are_refused(query: dict[str, str]) -> None:
    with pytest.raises(ApiError):
        live.run(query)


def test_a_leak_appears_at_the_step_that_causes_it() -> None:
    """With stale key reuse, u9 cannot read anything before it joins; the step where
    it joins turns its e0 cell red, because the "new" key has the old bytes."""
    steps = _steps(id="4", scheme="star", fault="stale_key_reuse")
    labels = [row["label"] for row in steps[0]["grid"]["rows"]]
    u9 = labels.index("u9")
    assert steps[0]["grid"]["rows"][u9]["cells"][0] == "out"
    assert steps[0]["tone"] == "good"
    assert steps[1]["grid"]["rows"][u9]["cells"][0] == "leak"
    assert [u9, 0] in steps[1]["grid"]["fresh"]
    assert "u9 can now read e0 (before joining)" in steps[1]["caption"]


def test_scaling_can_compare_lkh_with_tgdh() -> None:
    steps = _steps(id="1", pair="lkh-tgdh")
    kinds = [p["kind"] for p in steps[0]["panels"]]
    assert kinds == ["lkh", "tgdh"]
    leave = next(s for s in steps if s["label"].endswith("leaves"))
    lkh, tgdh = leave["panels"]
    assert lkh["amount"] == lkh["wraps"] > 0
    assert tgdh["wraps"] == 0 and tgdh["amount"] > 0, "TGDH pays in exponentiations"
    assert any(n["sponsor"] for n in tgdh["after"]["nodes"])
    with pytest.raises(ApiError):
        live.run({"id": "1", "pair": "star-tgdh"})


@pytest.mark.parametrize("fault", ["stale_key_reuse", "no_sponsor_refresh"])
def test_tgdh_faults_show_as_key_reuse_not_leaks(fault: str) -> None:
    """Both TGDH faults break key freshness, not who can read: the grid stays free of
    red cells, the key-reuse row marks them, and the result is a warning."""
    last = _steps(id="4", scheme="tgdh", fault=fault)[-1]
    cells = {c for row in last["grid"]["rows"] for c in row["cells"]}
    assert "leak" not in cells and "lost" not in cells
    assert any(last["grid"]["reuse"])
    assert last["tone"] == "warn"
