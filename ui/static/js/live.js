// @Zeyad
// The live experiments page (live.html). Pick an experiment and press Run: the server
// runs a small version of it (ui/live.py) and returns its steps, which this page plays.
//
// Every step shows each group twice: first the tree before the change (the leaver in
// red, the joiner waiting in green), then the tree after it (replaced keys in orange,
// one blue arrow per wrap). Nodes slide to their new places, so you can see the tree
// grow and shrink. The column on the right holds the controls, the experiment's own
// picture (bars, timeline, read grid or forged message) and the list of steps.
//
// Keys: 1-7 pick an experiment, Enter runs it, Space plays or pauses, ← → step.

import { api, button, h, s } from "./dom.js";

const STEP_MS = 3200; // one step at 1x
const BEFORE_MS = 0.35; // share of a step that shows the tree before the change
const MOVE_MS = 650; // how long nodes take to slide
const SPEEDS = [0.5, 1, 2];

const state = {
  list: null, // /api/live: experiments, schemes and faults
  current: 0, // index into list.experiments
  options: { scheme: "lkh", fault: "none", pair: "star-lkh" },
  steps: [],
  at: 0, // step shown
  playing: false,
  speed: 1,
  running: false, // waiting for the server
  error: null,
  timers: [],
  trees: [], // one Tree per panel, kept while the run lasts so nodes can move
};

const experiment = () => state.list.experiments[state.current];
const clearTimers = () => {
  state.timers.forEach(clearTimeout);
  state.timers = [];
};
const later = (ms, fn) => state.timers.push(setTimeout(fn, ms / state.speed));

// ---- the tree drawing ----

const LEAF_GAP = 58;
const LEVEL_GAP = 84;
const PAD = 34;

// x and y of every node: leaves evenly spaced in order, each key centred over its
// children, one row per level.
function layout(tree) {
  const byId = new Map(tree.nodes.map((n) => [n.id, n]));
  const pos = new Map();
  let leaves = 0;
  let depth = 0;
  const place = (id, level) => {
    const node = byId.get(id);
    depth = Math.max(depth, level);
    let x;
    if (!node.children.length) {
      x = leaves * LEAF_GAP;
      leaves += 1;
    } else {
      const xs = node.children.map((c) => place(c, level + 1));
      x = (xs[0] + xs[xs.length - 1]) / 2;
    }
    pos.set(id, { x, y: level * LEVEL_GAP });
    return x;
  };
  place(tree.root, 0);
  return { pos, leaves, depth, byId };
}

const lerp = (a, b, t) => a + (b - a) * t;
const ease = (t) => (t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2);

// A tree that redraws itself in place, so a node keeps its element (and slides)
// from one step to the next.
class Tree {
  constructor(width, height) {
    this.width = width;
    this.height = height;
    this.edges = s("g", { class: "edges" });
    this.arrows = s("g", { class: "arrows" });
    this.nodes = s("g", { class: "nodes" });
    this.badges = s("g", { class: "badges" });
    // never drawn larger than 1.25× its own size, so a small group is not blown up
    this.svg = s("svg", { viewBox: `0 0 ${width} ${height}`, class: "lv-svg", role: "img", style: `max-width: ${Math.round(width * 1.25)}px` },
      s("defs", {}, s("marker", { id: "lv-head", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" },
        s("path", { d: "M 0 0 L 10 5 L 0 10 z", class: "lv-head" }))),
      this.edges, this.arrows, this.nodes, this.badges);
    this.elements = new Map(); // node id -> {g, edge}
    this.at = new Map(); // node id -> current {x, y}
    this.frame = null;
  }

  // marks: {leaving: [member], joining: [member], roles: {member: role}, changes, arrows}
  show(tree, marks) {
    cancelAnimationFrame(this.frame);
    const { pos, leaves, depth, byId } = layout(tree);
    const dx = (this.width - (leaves - 1) * LEAF_GAP) / 2;
    const dy = PAD + Math.max(0, (this.height - 2 * PAD - depth * LEVEL_GAP) / 2) * 0.4;
    for (const p of pos.values()) {
      p.x += dx;
      p.y += dy;
    }
    const leaving = new Set(marks.leaving ?? []);
    const roles = marks.roles ?? {};
    const from = new Map(this.at);

    // nodes that are new, kept or gone
    for (const [id, node] of byId) {
      let el = this.elements.get(id);
      if (!el) {
        el = this.make(node);
        const parent = node.parent === null ? null : from.get(node.parent);
        from.set(id, parent ?? pos.get(id));
        el.g.classList.add("entering");
        this.elements.set(id, el);
        requestAnimationFrame(() => el.g.classList.remove("entering"));
      }
      el.parent = node.parent;
      el.g.classList.remove("exiting");
      el.g.classList.toggle("changed", Boolean(marks.changes && node.changed));
      el.g.classList.toggle("sponsor", Boolean(marks.changes && node.sponsor));
      el.g.classList.toggle("leaving", node.member !== null && leaving.has(node.member));
      el.g.classList.toggle("waiting", node.member !== null && leaving.has(node.member) && Boolean(marks.waiting));
      for (const role of ["attacker", "victim"]) {
        el.g.classList.toggle(role, roles[String(node.member)] === role);
      }
      if (node.member === null) el.version.textContent = `v${node.version}`;
      el.edge.classList.toggle("hidden", node.parent === null);
    }
    for (const [id, el] of this.elements) {
      if (byId.has(id)) continue;
      el.g.classList.add("exiting");
      el.edge.classList.add("hidden");
      this.elements.delete(id);
      setTimeout(() => {
        el.g.remove();
        el.edge.remove();
      }, 600);
    }

    // slide everything from where it was to where it goes
    this.arrows.replaceChildren();
    const start = performance.now();
    const step = (now) => {
      const t = Math.min(1, (now - start) / MOVE_MS);
      const k = ease(t);
      for (const [id, el] of this.elements) {
        const a = from.get(id) ?? pos.get(id);
        const b = pos.get(id);
        const p = { x: lerp(a.x, b.x, k), y: lerp(a.y, b.y, k) };
        this.at.set(id, p);
        el.g.setAttribute("transform", `translate(${p.x} ${p.y})`);
      }
      for (const el of this.elements.values()) {
        if (el.parent === null) continue;
        const child = this.at.get(el.id);
        const parent = this.at.get(el.parent);
        if (!child || !parent) continue;
        el.edge.setAttribute("x1", parent.x);
        el.edge.setAttribute("y1", parent.y);
        el.edge.setAttribute("x2", child.x);
        el.edge.setAttribute("y2", child.y);
      }
      if (t < 1) this.frame = requestAnimationFrame(step);
      else if (marks.arrows) this.drawArrows(tree.wraps);
    };
    this.frame = requestAnimationFrame(step);

    // newcomers waiting to join, shown beside the tree
    this.badges.replaceChildren(
      ...(marks.joining ?? []).map((m, i) =>
        s("g", { class: "badge joining", transform: `translate(${this.width - 70} ${26 + i * 34})` },
          s("rect", { x: -34, y: -14, width: 68, height: 28, rx: 14 }),
          s("text", { y: 5 }, `+ u${m}`))));
  }

  make(node) {
    const leaf = node.member !== null;
    const g = s("g", { class: `lv-node ${leaf ? "leaf" : "key"}` });
    let version = null;
    if (leaf) {
      g.append(s("rect", { x: -22, y: -14, width: 44, height: 28, rx: 7, class: "shape" }),
        s("text", { y: 5 }, `u${node.member}`));
    } else {
      version = s("text", { x: 21, y: -13, class: "version" }, `v${node.version}`);
      g.append(s("circle", { r: 17, class: "shape" }),
        s("text", { y: 5 }, node.parent === null ? "GK" : `K${node.id}`), version);
    }
    const edge = s("line", { class: "edge" });
    this.edges.append(edge);
    this.nodes.append(g);
    return { id: node.id, g, edge, version, parent: node.parent };
  }

  // one curved arrow per wrap, from the key used to wrap to the key wrapped
  drawArrows(wraps) {
    this.arrows.replaceChildren(...wraps.map(([from, to], i) => {
      const a = this.at.get(from);
      const b = this.at.get(to);
      if (!a || !b) return null;
      const mx = (a.x + b.x) / 2 + (a.y - b.y) * 0.18;
      const my = (a.y + b.y) / 2 - Math.abs(a.x - b.x) * 0.08;
      const r = 19;
      const len = Math.hypot(b.x - mx, b.y - my) || 1;
      const end = { x: b.x - ((b.x - mx) / len) * r, y: b.y - ((b.y - my) / len) * r };
      return s("path", {
        d: `M ${a.x} ${a.y - 14} Q ${mx} ${my} ${end.x} ${end.y}`,
        class: "arrow",
        "marker-end": "url(#lv-head)",
        style: `animation-delay: ${Math.min(i * 40, 900)}ms`,
      });
    }).filter(Boolean));
  }
}

// One Tree per panel. All panels get the size of the biggest tree in the run, so
// two groups side by side are drawn at the same scale and can be compared.
function makeTrees(steps) {
  const count = Math.max(...steps.map((st) => st.panels.length));
  let leaves = 1;
  let depth = 1;
  for (const st of steps) {
    for (const panel of st.panels) {
      for (const tree of [panel.before, panel.after]) {
        if (!tree) continue;
        const l = layout(tree);
        leaves = Math.max(leaves, l.leaves);
        depth = Math.max(depth, l.depth);
      }
    }
  }
  const width = Math.max(leaves * LEAF_GAP + 2 * PAD, 420);
  const height = depth * LEVEL_GAP + 2 * PAD + 10;
  return Array.from({ length: count }, () => new Tree(width, height));
}

// ---- the pictures in the side column ----

function bars(data, max) {
  const W = 400;
  const H = 190;
  const base = H - 34;
  const group = (W - 30) / Math.max(data.labels.length, 1);
  const bar = Math.min(18, (group - 10) / data.series.length);
  const y = (v) => base - (v / max) * (base - 14);
  return h("figure", { class: "lv-figure" },
    h("figcaption", {}, "Cost of each change"),
    s("svg", { viewBox: `0 0 ${W} ${H}`, class: "lv-bars" },
      s("line", { x1: 24, x2: W, y1: base, y2: base, class: "axis" }),
      data.labels.map((label, i) => {
        const x0 = 30 + i * group + (group - bar * data.series.length) / 2;
        return s("g", {},
          data.series.map((series, j) => {
            const v = series.values[i];
            return s("g", { class: `bar ${series.kind}` },
              s("rect", { x: x0 + j * bar, y: y(v), width: bar - 2, height: base - y(v) }),
              s("text", { x: x0 + j * bar + bar / 2 - 1, y: y(v) - 4, class: "value" }, `${v}`));
          }),
          s("text", { x: 30 + i * group + group / 2, y: base + 16, class: "label" }, label));
      })),
    legend(data.series.map((x) => [x.kind, x.name])));
}

function legend(items) {
  return h("div", { class: "lv-legend" },
    items.map(([kind, text]) => h("span", { class: `swatch ${kind}` }, h("i"), text)));
}

function timeline(data, counts) {
  const W = 400;
  const H = 120;
  const x = (t) => 24 + (t / data.length) * (W - 48);
  const windows = [];
  for (let t = data.window; t <= data.length; t += data.window) windows.push(t);
  return h("figure", { class: "lv-figure" },
    h("figcaption", {}, "Changes over time"),
    s("svg", { viewBox: `0 0 ${W} ${H}`, class: "lv-timeline" },
      s("rect", { x: x(0), y: 30, width: Math.max(0, x(data.now) - x(0)), height: 44, class: "past" }),
      s("line", { x1: x(0), x2: x(data.length), y1: 74, y2: 74, class: "axis" }),
      windows.map((t) => s("g", { class: `window ${t <= data.now ? "done" : ""}` },
        s("line", { x1: x(t), x2: x(t), y1: 26, y2: 82 }),
        s("text", { x: x(t), y: 112 }, "rekey"))),
      data.events.map((e) => s("g", { class: `event ${e.kind} ${e.t <= data.now ? "done" : ""}`, transform: `translate(${x(e.t)} 52)` },
        s("circle", { r: 7 }),
        s("text", { y: -12 }, `u${e.text.split(" ")[0].slice(1)}`))),
      [0, ...windows].map((t) => s("text", { x: x(t), y: 96, class: "tick" }, `${t} s`)),
      s("line", { x1: x(data.now), x2: x(data.now), y1: 24, y2: 80, class: "now" })),
    legend([["join", "join"], ["leave", "leave"]]),
    h("table", { class: "lv-counts" },
      h("tr", {}, h("th"), h("th", {}, "every change"), h("th", {}, `every ${data.window} s`)),
      counts.map((c) => h("tr", {}, h("th", {}, c.label), h("td", {}, `${c.a}`), h("td", { class: "b" }, `${c.b}`)))));
}

const CELL_TEXT = { in: "", out: "", leak: "✕", lost: "!" };

function grid(data, keyLegend) {
  const fresh = new Set((data.fresh ?? []).map(([row, col]) => `${row}:${col}`));
  return h("figure", { class: "lv-figure" },
    h("figcaption", {}, keyLegend ? "What one leaked key opens" : "Who can read each epoch"),
    h("table", { class: "lv-grid" },
      h("tr", {}, h("th"), data.epochs.map((e, i) =>
        h("th", { title: e.event, class: i === data.shown - 1 && !keyLegend ? "now" : "" }, `e${e.epoch}`))),
      data.reuse && data.reuse.some((n) => n)
        ? h("tr", { class: "reuse-row" },
          h("th", { class: "who" }, "key reused"),
          data.reuse.map((n, i) => i < data.shown
            ? h("td", { class: `cell ${n ? "reuse" : "out"}`, title: n ? `${n} reuse finding(s)` : "" }, n ? "↺" : "")
            : h("td", { class: "cell empty" })))
        : null,
      data.rows.map((row, r) => h("tr", {},
        h("th", { class: "who" }, row.label),
        row.cells.map((cell, i) => i < data.shown
          ? h("td", { class: `cell ${cell} ${keyLegend ? "key" : ""} ${fresh.has(`${r}:${i}`) ? "fresh" : ""}` }, CELL_TEXT[cell])
          : h("td", { class: "cell empty" }))))),
    keyLegend
      ? legend([["in key", "leaked epoch"], ["leak", "also opened"], ["out", "stays closed"]])
      : legend([
        ["in", "member, can read"], ["out", "not a member, cannot"], ["leak", "reads without being a member"],
        ...(data.reuse && data.reuse.some((n) => n) ? [["reuse", "a key came back"]] : []),
      ]));
}

function message(data) {
  const signed = data.signed === null ? "" : data.signed ? "signed ✓" : "no signature";
  const verdict = data.accepted === null ? "" : data.accepted ? "ACCEPTED" : "REJECTED";
  return h("figure", { class: "lv-figure" },
    h("figcaption", {}, "The forged rekey message"),
    h("div", { class: "lv-message" },
      h("span", { class: "who attacker" }, data.from),
      h("span", { class: "envelope" }, h("b", {}, "✉ new group key"), h("small", {}, signed || "…")),
      h("span", { class: "who victim" }, data.to)),
    verdict ? h("p", { class: `lv-stamp ${data.accepted ? "bad" : "good"}` }, verdict) : null);
}

function picture(step, steps) {
  if (step.bars) {
    const all = steps[steps.length - 1].bars;
    const max = Math.max(1, ...all.series.flatMap((x) => x.values));
    return bars(step.bars, max);
  }
  if (step.timeline) return timeline(step.timeline, step.counts);
  if (step.grid) return grid(step.grid, step.grid.legend === "key");
  if (step.message) return message(step.message);
  return null;
}

// ---- playing ----

function stop() {
  state.playing = false;
  clearTimers();
}

function next() {
  if (state.at >= state.steps.length - 1) {
    stop();
    render();
    return;
  }
  state.at += 1;
  show();
  later(STEP_MS, next);
}

function play() {
  if (!state.steps.length) return;
  clearTimers();
  state.playing = true;
  if (state.at >= state.steps.length - 1) {
    state.at = 0;
    state.trees = makeTrees(state.steps);
    render();
  }
  show();
  later(STEP_MS, next);
}

function go(index) {
  stop();
  state.at = Math.min(Math.max(index, 0), state.steps.length - 1);
  show();
}

async function run() {
  if (state.running) return;
  stop();
  state.running = true;
  state.error = null;
  render();
  const query = new URLSearchParams({ id: experiment().id, ...state.options });
  if (!experiment().options.includes("pair")) query.delete("pair");
  try {
    const result = await api(`/api/live/run?${query}`);
    state.steps = result.steps;
    state.trees = makeTrees(state.steps);
    state.at = 0;
    state.running = false;
    render();
    play();
  } catch (error) {
    state.running = false;
    state.error = error.message;
    render();
  }
}

function choose(index) {
  if (index === state.current || state.running) return;
  stop();
  state.current = index;
  state.steps = [];
  state.trees = [];
  state.at = 0;
  state.error = null;
  render();
}

// ---- the page ----

// Draws the current step: the trees (before, then after), caption, picture, list.
function show() {
  clearTimers();
  if (state.playing) later(STEP_MS, next);
  const step = state.steps[state.at];
  const twoPhase = step.panels.some((p) => p.before);
  step.panels.forEach((panel, i) => {
    const tree = state.trees[i];
    const roles = panel.roles;
    if (panel.before) {
      tree.show(panel.before, { leaving: panel.leaving, joining: panel.joining, roles });
      later(STEP_MS * BEFORE_MS, () => tree.show(panel.after, { changes: true, arrows: true, roles, leaving: [] }));
    } else if (twoPhase) {
      later(STEP_MS * BEFORE_MS, () => tree.show(panel.after, { leaving: panel.leaving, waiting: panel.waiting, roles }));
    } else {
      tree.show(panel.after, { changes: state.at === 0, arrows: state.at === 0 && !panel.waiting, leaving: panel.leaving, waiting: panel.waiting, roles });
    }
  });
  render();
}

function controls() {
  const ready = state.steps.length > 0;
  const wanted = experiment().options;
  const select = (label, value, options, onchange) => h("label", {}, label,
    h("select", { value, onchange: (e) => onchange(e.target.value) },
      options.map(([v, text]) => h("option", { value: v }, text))));
  return h("div", { class: "lv-controls" },
    wanted.includes("pair")
      ? select("Compare", state.options.pair, state.list.pairs.map((x) => [x.id, x.name]), (v) => {
        state.options.pair = v;
        state.steps = [];
        state.trees = [];
        state.at = 0;
        render();
      })
      : null,
    wanted.includes("scheme")
      ? select("Scheme", state.options.scheme, state.list.schemes.map((x) => [x.id, x.name]), (v) => {
        state.options.scheme = v;
        state.options.fault = "none";
        render();
      })
      : null,
    wanted.includes("fault")
      ? select("Fault", state.options.fault, state.list.faults[state.options.scheme].map((f) => [f, f === "none" ? "none (correct)" : f.replaceAll("_", " ")]), (v) => {
        state.options.fault = v;
        render();
      })
      : null,
    h("div", { class: "lv-buttons" },
      button(state.running ? "Running…" : ready ? "↻ Run again" : "▶ Run", run, { class: "primary lv-run", disabled: state.running }),
      button(state.playing ? "❚❚" : "▶", () => (state.playing ? (stop(), render()) : play()), { disabled: !ready, title: "play / pause (space)" }),
      button("←", () => go(state.at - 1), { disabled: !ready || state.at === 0, title: "previous step" }),
      button("→", () => go(state.at + 1), { disabled: !ready || state.at >= state.steps.length - 1, title: "next step" })),
    h("div", { class: "lv-speed" }, "speed",
      SPEEDS.map((x) => button(`${x}×`, () => {
        state.speed = x;
        render();
      }, { class: x === state.speed ? "current" : "" }))));
}

function stepList() {
  return h("ol", { class: "lv-steps" },
    state.steps.map((st, i) => h("li", {
      class: `${i === state.at ? "current" : ""} ${i < state.at ? "done" : ""} ${st.tone ? `t-${st.tone}` : ""}`,
      onclick: () => go(i),
    }, st.label)));
}

function render() {
  document.getElementById("experiments").replaceChildren(...state.list.experiments.map((e, i) =>
    button(h("span", {}, h("b", {}, `${e.id}`), ` ${e.title}`), () => choose(i), { class: i === state.current ? "current" : "" })));
  const e = experiment();
  const step = state.steps[state.at];
  const stage = document.getElementById("stage");

  const left = h("section", { class: "lv-main" },
    h("p", { class: "lv-number" }, `Experiment ${e.id}`),
    h("h2", {}, e.question),
    h("p", { class: "lv-watch" }, e.watch),
    state.error ? h("p", { class: "error-box" }, state.error) : null,
    step
      ? [
        h("div", { class: `lv-panels n${step.panels.length}` }, step.panels.map((panel, i) =>
          h("div", { class: "lv-panel" },
            h("div", { class: "lv-panel-head" },
              h("h3", {}, panel.title),
              panel.cost ? h("span", { class: `lv-cost ${panel.waiting ? "waiting" : ""}` }, panel.cost) : null),
            state.trees[i].svg))),
        h("p", { class: `lv-caption ${step.tone}` }, step.caption),
        h("div", { class: "lv-key" },
          h("span", { class: "k changed" }, "new key"),
          h("span", { class: "k arrow" }, "one wrap"),
          h("span", { class: "k leaving" }, "leaving"),
          h("span", { class: "k joining" }, "joining"),
          step.panels.some((p) => p.kind === "tgdh") ? h("span", { class: "k sponsor" }, "TGDH sponsor") : null),
      ]
      : h("div", { class: "lv-empty" }, state.running ? "Running…" : h("div", {},
        h("p", { class: "lv-setup" }, e.setup),
        h("p", {}, "Press ", h("b", {}, "Run"), " (or Enter) to start."))));

  const right = h("aside", { class: "lv-side" },
    controls(),
    step ? picture(step, state.steps) : null,
    state.steps.length ? [h("h4", {}, "Steps"), stepList()] : null);

  stage.replaceChildren(left, right);
}

function onKey(event) {
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  if (["INPUT", "SELECT", "TEXTAREA"].includes(event.target.tagName)) return;
  if (/^[1-7]$/.test(event.key)) choose(Number(event.key) - 1);
  else if (event.key === "Enter") run();
  else if (event.key === " ") (state.playing ? (stop(), render()) : play());
  else if (event.key === "ArrowLeft") go(state.at - 1);
  else if (event.key === "ArrowRight") go(state.at + 1);
  else return;
  event.preventDefault();
}

async function start() {
  try {
    state.list = await api("/api/live");
  } catch (error) {
    document.getElementById("stage").replaceChildren(h("p", { class: "error-box" }, error.message));
    return;
  }
  document.addEventListener("keydown", onKey);
  render();
}

start();
