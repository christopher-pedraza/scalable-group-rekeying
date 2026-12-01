"""Produces the report's numbers that the experiments don't: the known-answer test
vectors, the access matrix, small groups, the depth of TGDH join sponsors, bytes with
the 2048-bit group, cost after heavy leaving, and primitive timings. Uses only the
public API of the schemes.

    uv run python -m figures.report_data

Writes results/report_data.json. Exits with an error if a test vector doesn't match.
The timings depend on the machine; everything else is the same on every run.
"""

import hashlib
import hmac
import json
import platform
import random
import statistics
import timeit
from collections.abc import Callable
from typing import Any

from experiments import common
from experiments.exp1_scaling import _average, _costs

from scalable_group_rekeying import crypto
from scalable_group_rekeying.scheme import RekeyOutcome, RekeyScheme, make_scheme
from scalable_group_rekeying.types import (
    DH_MODP,
    DH_TOY,
    Batch,
    DHParams,
    Epoch,
    KeyRef,
    MemberId,
    SchemeConfig,
    Snapshot,
)
from scalable_group_rekeying.verifier import can_read, closure
from scalable_group_rekeying.workload import random_events


def _members(n: int) -> list[MemberId]:
    return [MemberId(i) for i in range(1, n + 1)]


def _group(scheme: str, n: int, config: SchemeConfig | None = None) -> RekeyScheme:
    group = make_scheme(scheme, config or SchemeConfig(seed=common.SEED))
    group.init(_members(n))
    return group


# ---------- known-answer test vectors ----------


def _under(snapshot: Snapshot) -> dict[tuple[int, int], tuple[int, ...]]:
    """(node, version) -> the members below that node."""
    nodes = {node.id: node for node in snapshot.nodes}

    def below(i: int) -> list[int]:
        node = nodes[i]
        if node.member is not None:
            return [node.member]
        return [m for child in node.children for m in below(child)]

    return {(i, n.version): tuple(sorted(below(i))) for i, n in nodes.items()}


def _tree(snapshot: Snapshot) -> list[dict[str, object]]:
    """The tree as plain rows, for drawing."""
    under = _under(snapshot)
    return [
        {
            "id": n.id,
            "parent": n.parent,
            "children": list(n.children),
            "member": n.member,
            "under": list(under[(n.id, n.version)]),
            "changed": n.changed,
        }
        for n in snapshot.nodes
    ]


Shape = tuple[tuple[tuple[int, ...], ...], tuple[int, ...]]


def _wraps(
    outcome: RekeyOutcome, names: dict[tuple[int, int], tuple[int, ...]]
) -> list[dict[str, object]]:
    """Every wrap, naming each key by the members below its node."""
    return [
        {
            "to": msg.recipient,
            "wrapper": list(names[(w.wrapper.node, w.wrapper.version)]),
            "payloads": [list(names[(p.node, p.version)]) for p in w.payloads],
        }
        for msg in outcome.messages
        for w in msg.wraps
    ]


def _shapes(wraps: list[dict[str, Any]]) -> list[Shape]:
    return sorted(
        (tuple(tuple(p) for p in w["payloads"]), tuple(w["wrapper"])) for w in wraps
    )


def _span(first: int, last: int, *without: int) -> tuple[int, ...]:
    return tuple(m for m in range(first, last + 1) if m not in without)


def _paper_event(group: RekeyScheme, kind: str, member: int) -> dict[str, Any]:
    before = group.snapshot()
    outcome = getattr(group, kind)(MemberId(member))
    after = group.snapshot()
    names = _under(before) | _under(after)
    return {
        "wraps": _wraps(outcome, names),
        "before": _tree(before),
        "after": _tree(after),
    }


def wong_figure_5() -> dict[str, Any]:
    """Wong et al., Figure 5: d = 3, eight members, u9 joins and then leaves. Our
    builder fills from the left, so u9 lands beside u1 and u2 (the paper's u7, u8)."""
    group = _group("lkh", 8, SchemeConfig(seed=common.SEED, degree=3))
    join = _paper_event(group, "join", 9)
    leave = _paper_event(group, "leave", 9)
    old, new = _span(1, 8), _span(1, 9)
    sub_old, sub_new = (1, 2), (1, 2, 9)
    assert _shapes(join["wraps"]) == sorted(
        [((new,), old), ((sub_new,), sub_old), ((sub_new, new), (9,))]
    ), "Wong Figure 5, join"
    assert _shapes(leave["wraps"]) == sorted(
        [
            ((sub_old,), (1,)),
            ((sub_old,), (2,)),
            ((old,), sub_old),
            ((old,), (3, 4, 5)),
            ((old,), (6, 7, 8)),
        ]
    ), "Wong Figure 5, leave"
    return {"join": join, "leave": leave}


def rfc2627_figure_2() -> dict[str, Any]:
    """RFC 2627, Figure 2 and section 5.4.1: binary tree, 16 members, u11 leaves."""
    group = _group("lkh", 16, SchemeConfig(seed=common.SEED, degree=2))
    leave = _paper_event(group, "leave", 11)
    f, k = (12,), (9, 10, 12)
    n = _span(9, 16, 11)
    root = _span(1, 16, 11)
    assert _shapes(leave["wraps"]) == sorted(
        [
            ((f,), (12,)),
            ((k,), f),
            ((k,), (9, 10)),
            ((n,), k),
            ((n,), (13, 14, 15, 16)),
            ((root,), n),
            ((root,), _span(1, 8)),
        ]
    ), "RFC 2627 Figure 2"
    return {"leave": leave}


def _hkdf_sha256(secret: bytes, info: bytes) -> bytes:
    """RFC 5869 with no salt and one output block, written with the standard library
    so that the expected value doesn't come from the code under test."""
    prk = hmac.new(bytes(32), secret, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def tgdh_toy() -> dict[str, object]:
    """TGDH in the group p = 23, q = 11, alpha = 4 with shares chosen by hand. The
    expected values are worked out from the formula, not read from the scheme."""
    p, q, alpha = 23, 11, 4
    shares = {1: 3, 2: 5, 3: 2, 4: 7}
    refreshed = 7  # u1's new share when u2 leaves
    group = make_scheme("tgdh", SchemeConfig(seed=1, dh=DHParams(p, q, alpha)))
    draws = iter([*shares.values(), refreshed])
    group.keys.exponent = lambda _q: next(draws)  # type: ignore[method-assign, assignment]

    def root_secret(member: int) -> int:
        ref, _ = group.group_key()
        secret = group.keyring(MemberId(member)).get(ref)
        assert secret is not None
        return crypto.key_to_int(secret)

    k12 = pow(alpha, shares[1] * shares[2], p)
    k34 = pow(alpha, shares[3] * shares[4], p)
    before = pow(alpha, k12 * k34, p)
    after = pow(alpha, refreshed * k34, p)
    assert (k12, k34, before, after) == (3, 18, 6, 12), "hand calculation"

    keys = []
    group.init(_members(4))
    for expected, event in ((before, None), (after, 2)):
        if event is not None:
            group.leave(MemberId(event))
        for member in sorted(group.members()):
            assert root_secret(member) == expected, "TGDH root secret"
        key = _hkdf_sha256(bytes([expected]), b"tgdh-group-key")
        assert group.group_key()[1] == key, "TGDH group key"
        keys.append(key.hex())
    return {
        "p": p,
        "q": q,
        "alpha": alpha,
        "shares": shares,
        "refreshed_share": refreshed,
        "k12": k12,
        "k34": k34,
        "root_before": before,
        "root_after": after,
        "group_key_before": keys[0],
        "group_key_after": keys[1],
    }


# ---------- measurements ----------


def access_matrix(scheme: str) -> dict[str, object]:
    """Who can read which epoch of the shared scenario, by the verifier's closure."""
    sim, _ = common.simulate(SchemeConfig(seed=common.SEED), scheme=scheme)
    probes = {d.epoch: d for d in sim.transcript.data}
    people = sorted({m for r in sim.epochs for m in r.members})
    reads, member = {}, {}
    for person in people:
        ring = sim.scheme.keyring(person)
        keys = closure(
            (a.key for a in ring.history), sim.transcript, sim.scheme.config.dh
        )
        reads[person] = [can_read(keys, probes[r.epoch]) for r in sim.epochs]
        member[person] = [person in r.members for r in sim.epochs]
    return {"reads": reads, "member": member}


def small_groups() -> list[dict[str, object]]:
    """Fresh tree: the mean leave over every possible leaver, and one join."""
    rows: list[dict[str, object]] = []
    for n in (2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 16):
        for s in ("star", "lkh"):
            leaves = [_group(s, n).leave(m).cost.wraps for m in _members(n)]
            join = _group(s, n).join(MemberId(n + 1)).cost.wraps
            rows.append(
                {
                    "n": n,
                    "scheme": s,
                    "leave_wraps": round(statistics.mean(leaves), 2),
                    "join_wraps": join,
                }
            )
    return rows


def bytes_2048() -> list[dict[str, object]]:
    """Bytes per event on experiment 1's workload, TGDH using the 2048-bit group."""
    rows: list[dict[str, object]] = []
    for n in (16, 32, 64, 128, 256):
        events = random_events(_members(n), 60, seed=common.SEED)
        for s, dh in (("star", DH_TOY), ("lkh", DH_TOY), ("tgdh", DH_MODP)):
            config = SchemeConfig(seed=common.SEED, dh=dh)
            costs = _costs(s, _members(n), events, config)
            for kind in ("join", "leave"):
                chosen = [
                    c for c in costs if (c.n_joins if kind == "join" else c.n_leaves)
                ]
                size = _average(chosen)["bytes"]
                rows.append({"n": n, "scheme": s, "kind": kind, "bytes": size})
        print(f"  bytes, n={n}", flush=True)
    return rows


def after_heavy_leaving() -> list[dict[str, object]]:
    """Shrinks a group by leaves, then compares 16 more leaves with a fresh tree."""
    rows: list[dict[str, object]] = []
    cases = (("lkh", 1024, 256), ("lkh", 1024, 64), ("lkh", 1024, 32))
    for s, n, keep in (*cases, ("tgdh", 256, 64)):
        for pattern in ("random", "contiguous"):
            runs = []
            for seed in (1, 2, 3) if pattern == "random" else (1,):
                rng = random.Random(seed)
                group = _group(s, n, SchemeConfig(seed=seed))
                order = _members(n)
                if pattern == "random":
                    rng.shuffle(order)
                for m in order[: n - keep]:
                    group.leave(m)
                height = group.height()
                leavers = rng.sample(sorted(group.members()), 16)
                costs = [group.leave(m).cost for m in leavers]
                runs.append(
                    (
                        height,
                        statistics.mean(c.wraps for c in costs),
                        statistics.mean(c.modexp_serial for c in costs),
                    )
                )
            base = []
            for m in random.Random(1).sample(_members(keep), 16):
                group = _group(s, keep)
                base_height = group.height()
                base.append(group.leave(m).cost)
            rows.append(
                {
                    "scheme": s,
                    "start": n,
                    "left_with": keep,
                    "pattern": pattern,
                    "height": round(statistics.mean(r[0] for r in runs), 1),
                    "wraps": round(statistics.mean(r[1] for r in runs), 2),
                    "modexp_serial": round(statistics.mean(r[2] for r in runs), 2),
                    "fresh_height": base_height,
                    "fresh_wraps": round(statistics.mean(c.wraps for c in base), 2),
                    "fresh_modexp_serial": round(
                        statistics.mean(c.modexp_serial for c in base), 2
                    ),
                }
            )
        print(f"  shrink {s} to {keep}", flush=True)
    return rows


def tgdh_join_depths(n: int = 1024) -> dict[str, float]:
    """On experiment 1's workload, how deep the sponsor of each join sits, next to
    the height of the tree."""
    group = _group("tgdh", n)
    depths, heights = [], []
    for event in random_events(_members(n), 60, seed=common.SEED):
        outcome = group.apply(Batch.single(event))
        if not outcome.cost.n_joins:
            continue
        nodes = {node.id: node for node in group.snapshot().nodes}
        node = next(node for node in nodes.values() if node.is_sponsor)
        depth = 0
        while node.parent is not None:
            node, depth = nodes[node.parent], depth + 1
        depths.append(depth)
        heights.append(outcome.cost.height)
    return {
        "n": n,
        "joins": len(depths),
        "sponsor_depth": round(statistics.mean(depths), 2),
        "height": round(statistics.mean(heights), 2),
    }


def primitive_times() -> dict[str, object]:
    """Microseconds per call, best of five."""
    ks = crypto.KeySource(None)
    key, payload = ks.key(), ks.key()
    context = crypto.wrap_context(KeyRef(1, 0), (KeyRef(2, 0),), Epoch(1))
    blob = crypto.wrap(key, payload, context, ks.nonce())
    signing = ks.signing_key()
    public = crypto.public_key(signing)
    data = b"x" * 200
    signature = crypto.sign(signing, data)
    p = DH_MODP.p
    x = ks.exponent(DH_MODP.q)
    y = pow(DH_MODP.alpha, ks.exponent(DH_MODP.q), p)

    def best(f: Callable[[], object], n: int) -> float:
        return round(min(timeit.repeat(f, number=n, repeat=5)) / n * 1e6, 2)

    return {
        "machine": platform.processor() or platform.machine(),
        "python": platform.python_version(),
        "wrap": best(lambda: crypto.wrap(key, payload, context, ks.nonce()), 5000),
        "unwrap": best(lambda: crypto.unwrap(key, blob, context), 5000),
        "sign": best(lambda: crypto.sign(signing, data), 2000),
        "verify": best(lambda: crypto.verify(public, data, signature), 2000),
        "modexp_2048": best(lambda: pow(y, x, p), 20),
    }


def main() -> None:
    print("test vectors", flush=True)
    vectors = {
        "wong_figure_5": wong_figure_5(),
        "rfc2627_figure_2": rfc2627_figure_2(),
        "tgdh_toy": tgdh_toy(),
    }
    print("  all match", flush=True)
    data = {
        "vectors": vectors,
        "access": {s: access_matrix(s) for s in common.SCHEMES},
        "small_groups": small_groups(),
        "tgdh_join_depths": tgdh_join_depths(),
        "timing_us": primitive_times(),
        "after_heavy_leaving": after_heavy_leaving(),
        "bytes_2048": bytes_2048(),
    }
    common.RESULTS_DIR.mkdir(exist_ok=True)
    path = common.RESULTS_DIR / "report_data.json"
    path.write_text(json.dumps(data, indent=1) + "\n")
    print(f"saved to {path}")


if __name__ == "__main__":
    main()
