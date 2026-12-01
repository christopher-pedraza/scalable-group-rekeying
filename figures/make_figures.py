# /// script
# requires-python = ">=3.12"
# dependencies = ["matplotlib==3.11.2"]
# ///
"""Draws the report's figures from the JSON files in results/.

    uv run figures/make_figures.py

Needs results/exp1_scaling.json, exp2_degree.json, exp3_batch.json (from
experiments.run_all) and report_data.json (from figures.report_data). Writes PNG and
PDF files to results/figures/. matplotlib is installed into a separate environment by
uv, from the block at the top of this file.
"""

import json
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter, NullFormatter  # noqa: E402

DATA = Path(__file__).resolve().parent.parent / "results"
OUT = DATA / "figures"

# One fixed colour and marker per scheme, in every figure
STYLE = {
    "lkh": ("#257de0", "o", "LKH (d=4)"),
    "star": ("#f47230", "s", "Star"),
    "tgdh": ("#00b894", "^", "TGDH"),
}
INK, MUTED, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"

plt.rcParams.update(
    {
        "font.size": 8.5,
        "axes.titlesize": 9,
        "axes.titleweight": "bold",
        "axes.titlelocation": "left",
        "axes.edgecolor": AXIS,
        "axes.labelcolor": MUTED,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
        "text.color": INK,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.color": GRID,
        "grid.linewidth": 0.6,
        "lines.linewidth": 1.8,
        "lines.markersize": 5,
        "legend.frameon": False,
        "figure.dpi": 220,
    }
)


def load(name):
    return json.loads((DATA / f"{name}.json").read_text())


def plain(x, _pos=None):
    return f"{x:,.0f}" if x >= 1 else f"{x:g}"


def size_axis(ax, sizes):
    ax.set_xscale("log", base=2)
    ax.set_xticks(sizes, [str(n) for n in sizes])
    ax.xaxis.set_minor_formatter(NullFormatter())
    ax.set_xlabel("group size n")


def log_y(ax):
    ax.set_yscale("log")
    ax.yaxis.set_major_formatter(FuncFormatter(plain))
    ax.yaxis.set_minor_formatter(NullFormatter())


def end_label(ax, x, y, text):
    ax.annotate(
        text,
        (x, y),
        xytext=(5, 0),
        textcoords="offset points",
        va="center",
        color=INK,
        fontsize=8,
    )


def save(fig, name, *, tight=True):
    if tight:
        fig.tight_layout(w_pad=2.2)
    for ext in ("png", "pdf"):
        fig.savefig(OUT / f"{name}.{ext}", bbox_inches="tight")
    plt.close(fig)


def series(rows, **match):
    got = [r for r in rows if all(r[k] == v for k, v in match.items())]
    return sorted(got, key=lambda r: r["n"])


# ---------- the worked LKH example ----------


def key_name(under):
    """k129 for the node above u1, u2 and u9; k1-8 for a run of members."""
    if len(under) > 3 and under == list(range(under[0], under[-1] + 1)):
        return f"{under[0]}–{under[-1]}"
    return "".join(str(m) for m in under)


def layout(tree):
    """node id -> (x, y), leaves spread evenly from left to right."""
    nodes = {n["id"]: n for n in tree}
    root = next(n["id"] for n in tree if n["parent"] is None)
    place, leaves = {}, []

    def walk(i, depth):
        children = nodes[i]["children"]
        if not children:
            x = len(leaves)
            leaves.append(i)
        else:
            x = sum(walk(c, depth + 1) for c in children) / len(children)
        place[i] = (x, -depth)
        return x

    walk(root, 0)
    return nodes, place


def draw_tree(ax, tree, title, lines):
    nodes, place = layout(tree)
    blue = STYLE["lkh"][0]
    for i, node in nodes.items():
        for child in node["children"]:
            (x1, y1), (x2, y2) = place[i], place[child]
            ax.plot([x1, x2], [y1, y2], color=AXIS, lw=1, zorder=1)
    for i, node in nodes.items():
        x, y = place[i]
        if node["member"] is not None:
            label = f"u{node['member']}"
        else:
            label = "k" + key_name(node["under"])
        new = node["changed"]
        ax.text(
            x,
            y,
            label,
            ha="center",
            va="center",
            fontsize=7.5,
            color="white" if new else INK,
            zorder=2,
            bbox={
                "boxstyle": "round,pad=0.25",
                "fc": blue if new else "white",
                "ec": blue if new else MUTED,
                "lw": 0.8,
            },
        )
    ax.set_title(title)
    ax.text(
        0,
        -0.04,
        "\n".join(lines),
        transform=ax.transAxes,
        va="top",
        ha="left",
        fontsize=7.5,
        family="monospace",
    )
    ax.set_xlim(-0.6, 8.6)
    ax.set_ylim(-2.35, 0.35)
    ax.axis("off")


def wrap_lines(wraps, old):
    """The wraps as text, {payload} under wrapper. A wrapper whose key is replaced in
    this batch but still used is the old one."""
    lines = []
    for w in wraps:
        payload = ", ".join("k" + key_name(p) for p in w["payloads"])
        under = w["wrapper"]
        name = f"k_u{under[0]}" if len(under) == 1 else "k" + key_name(under)
        if tuple(under) in old:
            name += " (old)"
        to = "all" if w["to"] is None else f"u{w['to']}"
        lines.append(f"to {to}: {{{payload}}} under {name}")
    return lines


def figure_tree(data):
    example = data["vectors"]["wong_figure_5"]
    fig, (a, b) = plt.subplots(1, 2, figsize=(6.8, 2.5))
    draw_tree(
        a,
        example["join"]["after"],
        "(a) u9 joins: 3 wraps",
        wrap_lines(example["join"]["wraps"], {(1, 2), tuple(range(1, 9))}),
    )
    draw_tree(
        b,
        example["leave"]["after"],
        "(b) u9 leaves: 5 wraps",
        wrap_lines(example["leave"]["wraps"], set()),
    )
    save(fig, "fig_tree", tight=False)


# ---------- measurements ----------


def figure_scaling(e1):
    sizes = sorted({r["n"] for r in e1})
    fig, (a, b) = plt.subplots(1, 2, figsize=(6.8, 2.4))
    for ax, kind, title in ((a, "leave", "(a) Leave"), (b, "join", "(b) Join")):
        for s in ("star", "lkh"):
            colour, marker, label = STYLE[s]
            rows = series(e1, scheme=s, kind=kind)
            ax.plot(
                [r["n"] for r in rows],
                [r["wraps"] for r in rows],
                color=colour,
                marker=marker,
                label=label,
            )
            end_label(ax, rows[-1]["n"], rows[-1]["wraps"], label.split()[0])
        dense = [16 * 2 ** (i / 8) for i in range(49)]
        if kind == "leave":
            theory = {
                "star": lambda n: n - 1,
                "lkh": lambda n: 4 * math.log(n, 4) - 1,
            }
        else:
            theory = {"star": lambda n: 2, "lkh": lambda n: math.log(n, 4) + 1}
        for s, f in theory.items():
            ax.plot(
                dense,
                [f(n) for n in dense],
                color=INK,
                lw=0.8,
                ls=(0, (3, 2)),
                label="formula" if s == "lkh" else None,
            )
        ax.set_title(title)
        size_axis(ax, sizes)
        ax.set_xlim(14, 2300)
        ax.set_ylabel("wraps per event")
    log_y(a)
    b.set_ylim(0, 7.5)
    a.legend(loc="upper left")
    save(fig, "fig_scaling")


def figure_bytes(rows_all):
    sizes = sorted({r["n"] for r in rows_all})
    fig, (a, b) = plt.subplots(1, 2, figsize=(6.8, 2.4), sharey=True)
    for ax, kind, title in ((a, "join", "(a) Join"), (b, "leave", "(b) Leave")):
        for s in ("star", "lkh", "tgdh"):
            colour, marker, label = STYLE[s]
            if s == "tgdh":
                label = "TGDH (2048-bit)"
            rows = series(rows_all, scheme=s, kind=kind)
            ax.plot(
                [r["n"] for r in rows],
                [r["bytes"] for r in rows],
                color=colour,
                marker=marker,
                label=label,
            )
            end_label(ax, rows[-1]["n"], rows[-1]["bytes"], label.split()[0])
        ax.set_title(title)
        size_axis(ax, sizes)
        ax.set_xlim(14, 520)
    log_y(a)
    a.set_ylabel("bytes sent per event")
    b.legend(*a.get_legend_handles_labels(), loc="upper left")
    save(fig, "fig_bytes")


def figure_tgdh(e1):
    sizes = sorted({r["n"] for r in e1})
    fig, (a, b) = plt.subplots(1, 2, figsize=(6.8, 2.4))
    colour = STYLE["tgdh"][0]
    panels = (
        (a, "modexp_serial", "(a) Busiest member"),
        (b, "modexp_total", "(b) Sum over all members"),
    )
    for ax, key, title in panels:
        for kind, ls, marker in (("leave", "-", "^"), ("join", (0, (4, 2)), "v")):
            rows = series(e1, scheme="tgdh", kind=kind)
            ax.plot(
                [r["n"] for r in rows],
                [r[key] for r in rows],
                color=colour,
                ls=ls,
                marker=marker,
                label=kind,
            )
            end_label(ax, rows[-1]["n"], rows[-1][key], kind)
        ax.set_title(title)
        size_axis(ax, sizes)
        ax.set_xlim(14, 2300)
        ax.set_ylabel("modular exponentiations")
    rows = series(e1, scheme="tgdh", kind="leave")
    a.plot(
        [r["n"] for r in rows],
        [2 * r["height"] - 2 for r in rows],
        color=INK,
        lw=0.8,
        ls=(0, (1, 2)),
        label="2h − 2 (measured h)",
    )
    a.set_ylim(0, 28)
    log_y(b)
    a.legend(loc="upper left")
    save(fig, "fig_tgdh")


def figure_degree_and_batch(e2, e3):
    fig, (a, b, c) = plt.subplots(
        1, 3, figsize=(6.8, 2.35), gridspec_kw={"width_ratios": [1.15, 1, 1]}
    )

    # degree sweep at n = 1024
    colour = STYLE["lkh"][0]
    curves = {}
    for kind, marker, ls in (("leave", "o", "-"), ("join", "v", (0, (4, 2)))):
        rows = sorted(
            (r for r in e2 if r["n"] == 1024 and r["kind"] == kind),
            key=lambda r: r["degree"],
        )
        curves[kind] = rows
        x = [r["degree"] for r in rows]
        a.plot(x, [r["wraps"] for r in rows], color=colour, marker=marker, ls=ls)
        a.plot(
            x,
            [r["predicted_wraps"] for r in rows],
            color=INK,
            lw=0.8,
            ls=(0, (1, 2)),
        )
        end_label(a, x[-1], rows[-1]["wraps"], kind)
    mean = [
        (j["wraps"] + k["wraps"]) / 2
        for j, k in zip(curves["join"], curves["leave"], strict=True)
    ]
    x = [r["degree"] for r in curves["join"]]
    a.plot(x, mean, color=colour, marker="D", ls=(0, (6, 1, 1, 1)))
    end_label(a, x[-1], mean[-1], "mean")
    a.set_title("(a) LKH degree")
    a.set_xlabel("degree d  (n = 1024)")
    a.set_ylabel("wraps per event")
    a.set_xlim(1.7, 10.3)
    a.set_xticks(range(2, 9))
    a.set_ylim(0, 28)

    rows3 = [r for r in e3 if r["n"] == 1024]
    for s in ("star", "lkh"):
        colour, marker, label = STYLE[s]
        rows = sorted(
            (r for r in rows3 if r["scheme"] == s), key=lambda r: r["interval"]
        )
        b.plot(
            [r["interval"] for r in rows],
            [r["wraps_per_event"] for r in rows],
            color=colour,
            marker=marker,
        )
        end_label(
            b, rows[-1]["interval"], rows[-1]["wraps_per_event"], label.split()[0]
        )
    log_y(b)
    b.set_title("(b) Batching: cost")
    b.set_ylabel("wraps per event")

    rows = sorted(
        (r for r in rows3 if r["scheme"] == "lkh"), key=lambda r: r["interval"]
    )
    for key, ls, marker, label in (
        ("leave_window_max", (0, (4, 2)), "v", "max"),
        ("leave_window_avg", "-", "o", "mean"),
    ):
        c.plot(
            [r["interval"] for r in rows],
            [r[key] for r in rows],
            color=MUTED,
            ls=ls,
            marker=marker,
        )
        end_label(c, rows[-1]["interval"], rows[-1][key], label)
    c.set_title("(c) Leaver's window")
    c.set_ylabel("seconds (simulated)")
    for ax in (b, c):
        ax.set_xlabel("interval T (s)")
        ax.set_xlim(-3, 68)
    save(fig, "fig_degree_batch")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    e1 = load("exp1_scaling")
    data = load("report_data")
    figure_tree(data)
    figure_scaling(e1)
    figure_bytes(data["bytes_2048"])
    figure_tgdh(e1)
    figure_degree_and_batch(load("exp2_degree"), load("exp3_batch"))
    print(f"wrote {len(list(OUT.glob('*.png')))} figures to {OUT}")


if __name__ == "__main__":
    main()
