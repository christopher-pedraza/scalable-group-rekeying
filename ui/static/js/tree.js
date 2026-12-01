// Draws a Snapshot as SVG, with zoom, pan, collapsing and message arrows. All three
// schemes are drawn the same way; blinded keys, sponsor and co-path appear only
// where the snapshot has them.

import { add, button, h, keyName, s } from "./dom.js";
import { index, layout, leafOf, pathUp } from "./layout.js";

const MARGIN = { x: 70, top: 56, bottom: 50 };
const MIN_WIDTH = 640; // a small tree is not blown up beyond this
const MIN_HEIGHT = 360;
const MAX_ARROWS = 60;

function bounds(drawn) {
  let x = -MARGIN.x;
  let y = -MARGIN.top;
  let width = drawn.width + 2 * MARGIN.x;
  let height = drawn.height + MARGIN.top + MARGIN.bottom;
  if (width < MIN_WIDTH) {
    x -= (MIN_WIDTH - width) / 2;
    width = MIN_WIDTH;
  }
  height = Math.max(height, MIN_HEIGHT);
  return [x, y, width, height];
}

// view: {box} kept by the caller, so zoom and pan survive a redraw
function panAndZoom(svg, view, full) {
  const box = view.box || [...full];
  const set = () => {
    view.box = box;
    svg.setAttribute("viewBox", box.join(" "));
  };
  const zoom = (factor, cx = box[0] + box[2] / 2, cy = box[1] + box[3] / 2) => {
    const width = Math.min(Math.max(box[2] * factor, 200), full[2] * 4);
    const scale = width / box[2];
    box[0] = cx - (cx - box[0]) * scale;
    box[1] = cy - (cy - box[1]) * scale;
    box[2] = width;
    box[3] *= scale;
    set();
  };
  // screen pixels to drawing units; the drawing is centred and keeps its shape
  const unit = () => {
    const area = svg.getBoundingClientRect(); // clientWidth can be 0 for SVG
    return Math.max(box[2] / (area.width || 1), box[3] / (area.height || 1));
  };
  svg.addEventListener(
    "wheel",
    (event) => {
      event.preventDefault();
      const area = svg.getBoundingClientRect();
      const u = unit();
      const cx = box[0] + box[2] / 2 + (event.clientX - area.left - area.width / 2) * u;
      const cy = box[1] + box[3] / 2 + (event.clientY - area.top - area.height / 2) * u;
      zoom(event.deltaY > 0 ? 1.15 : 1 / 1.15, cx, cy);
    },
    { passive: false },
  );
  let last = null;
  svg.addEventListener("pointerdown", (event) => {
    if (event.button === 0) last = [event.clientX, event.clientY, false];
  });
  svg.addEventListener("pointermove", (event) => {
    if (!last) return;
    const dx = event.clientX - last[0];
    const dy = event.clientY - last[1];
    if (!last[2] && Math.hypot(dx, dy) < 4) return; // still a click
    if (!last[2]) svg.setPointerCapture(event.pointerId);
    box[0] -= dx * unit();
    box[1] -= dy * unit();
    last = [event.clientX, event.clientY, true];
    set();
  });
  const release = () => {
    last = null;
  };
  svg.addEventListener("pointerup", release);
  svg.addEventListener("pointercancel", release);
  set();
  return {
    zoom,
    fit: () => {
      box.splice(0, 4, ...full);
      set();
    },
  };
}

function nodeTitle(item) {
  const node = item.node;
  const lines = [
    `node ${node.id}, key version ${node.version} (${keyName({ node: node.id, version: node.version })})`,
    `key fingerprint ${node.key_fp || "unknown"}`,
    `members below: ${node.size}`,
  ];
  if (node.bk_fp) lines.push(`blinded key fingerprint ${node.bk_fp}`);
  if (node.changed) lines.push("changed by the last batch");
  if (node.is_sponsor) lines.push("sponsor of the last event");
  if (node.on_copath) lines.push("on the co-path of the highlighted member");
  if (node.held) lines.push("its secret is held by the highlighted member");
  return lines.join("\n");
}

function drawItem(item, context) {
  const { classes, group, onNode } = context;
  const names = ["node", item.type];
  const parts = [];
  if (item.type === "more") {
    parts.push(
      s("rect", { x: -34, y: -15, width: 68, height: 30, rx: 15, class: "shape" }),
      s("text", { y: 4, class: "label" }, `+${item.count} more`),
      s("title", {}, "click to show every child"),
    );
  } else {
    const node = item.node;
    names.push(...classes(node));
    if (item.type === "leaf") {
      parts.push(
        s("rect", { x: -26, y: -17, width: 52, height: 34, rx: 7, class: "shape" }),
        s("text", { y: 5, class: "member" }, `u${node.member}`),
      );
    } else if (item.type === "collapsed") {
      parts.push(
        s("path", { d: "M0,-20 L30,18 L-30,18 Z", class: "shape" }),
        s("text", { y: 12, class: "label" }, `${node.size}`),
      );
    } else {
      parts.push(
        s("circle", { r: 17, class: "shape" }),
        s("text", { y: 4, class: "label" }, node.member ? `u${node.member}` : `${node.id}`),
      );
    }
    if (node.on_copath) {
      parts.unshift(s("circle", { r: 27, class: "copath-ring" }));
    }
    if (node.held) {
      parts.push(s("circle", { cx: 22, cy: -15, r: 5, class: "held-dot" }));
    }
    if (node.is_sponsor) {
      parts.push(
        s("rect", { x: -31, y: -35, width: 62, height: 15, rx: 4, class: "sponsor-tag" }),
        s("text", { y: -24, class: "sponsor-text" }, "sponsor"),
      );
    }
    parts.push(
      s("text", { y: 32, class: "fp" }, `${node.key_fp || "?"} v${node.version}`),
      node.bk_fp ? s("text", { y: 44, class: "bk" }, `bk ${node.bk_fp}`) : null,
      s("title", {}, nodeTitle(item)),
    );
  }
  const element = s(
    "g",
    {
      class: names.join(" "),
      transform: `translate(${item.x},${item.y})`,
      onclick: () => onNode(item),
      onkeydown: (event) => {
        if (event.key !== "Enter") return;
        event.preventDefault();
        onNode(item);
      },
      tabindex: 0,
    },
    parts,
  );
  group.append(element);
}

function arrowPath(from, to) {
  if (from === to) {
    return `M${from.x - 12},${from.y - 16} C${from.x - 48},${from.y - 66} ${from.x + 48},${from.y - 66} ${from.x + 12},${from.y - 18}`;
  }
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const length = Math.hypot(dx, dy) || 1;
  const bend = Math.min(60, length / 3);
  const mx = (from.x + to.x) / 2 - (dy / length) * bend;
  const my = (from.y + to.y) / 2 + (dx / length) * bend;
  const trim = (x, y, tx, ty, by) => {
    const d = Math.hypot(tx - x, ty - y) || 1;
    return [x + ((tx - x) / d) * by, y + ((ty - y) / d) * by];
  };
  const [sx, sy] = trim(from.x, from.y, mx, my, 20);
  const [ex, ey] = trim(to.x, to.y, mx, my, 24);
  return `M${sx},${sy} Q${mx},${my} ${ex},${ey}`;
}

// arrows: [{from, to, label}] with node ids. Returns how many could not be drawn.
function drawArrows(group, drawn, arrows) {
  const items = new Map(drawn.items.map((item) => [item.key, item]));
  const find = (id) => items.get(drawn.where.get(id));
  const seen = new Set();
  let missing = 0;
  for (const arrow of arrows) {
    const from = find(arrow.from);
    const to = find(arrow.to);
    if (!from || !to) {
      missing += 1;
      continue;
    }
    const pair = `${from.key}>${to.key}`;
    if (seen.has(pair)) continue;
    seen.add(pair);
    if (seen.size > MAX_ARROWS) break;
    const path = arrowPath(from, to);
    group.append(
      s("path", { d: path, class: "arrow", "marker-end": "url(#head)" },
        arrow.label ? s("title", {}, arrow.label) : null),
    );
  }
  return missing;
}

// options:
//   toggled   Map id -> open/closed, kept by the caller
//   view      {} kept by the caller for zoom and pan
//   member    member whose path is highlighted
//   marks     Map id -> extra class names
//   focus     extra node ids to keep visible
//   arrows    [{from, to, label}]
//   groupKey  {fp} to label the root with
//   budget    visible leaves before collapsing
//   redraw    called after a node is opened or closed
export function treeView(snapshot, options = {}) {
  const {
    toggled = new Map(),
    view = {},
    member = null,
    marks = new Map(),
    arrows = [],
    groupKey = null,
    budget = 24,
    onMember = null,
  } = options;
  // presentation mode has larger text: wider spacing, so fewer leaves at once
  const large = document.body.classList.contains("presentation");
  const byId = index(snapshot);
  const leaf = member === null ? null : leafOf(snapshot, member);
  const path = new Set(leaf ? pathUp(byId, leaf.id) : []);
  const focus = new Set(options.focus || []);
  if (leaf) focus.add(leaf.id);
  for (const node of snapshot.nodes) if (node.is_sponsor) focus.add(node.id);
  const drawn = layout(snapshot, {
    focus: [...focus],
    toggled,
    budget: large ? Math.ceil(budget * 0.7) : budget,
    dx: large ? 100 : undefined,
  });
  const full = bounds(drawn);

  const edges = s("g", { class: "edges" });
  for (const { from, to } of drawn.edges) {
    const onPath = to.node && path.has(to.node.id);
    edges.append(
      s("line", {
        x1: from.x, y1: from.y, x2: to.x, y2: to.y,
        class: onPath ? "edge path" : "edge",
      }),
    );
  }
  const nodes = s("g", { class: "nodes" });
  const classes = (node) =>
    [
      node.changed && "changed",
      node.held && "held",
      node.on_copath && "copath",
      node.is_sponsor && "sponsor",
      path.has(node.id) && "path",
      ...(marks.get(node.id) || []),
    ].filter(Boolean);

  const container = h("div", { class: "tree" });
  const redraw = () => container.replaceWith(treeView(snapshot, options));
  const onNode = (item) => {
    if (item.type === "more") toggled.set(item.parent, true);
    else if (item.type === "collapsed") toggled.set(item.node.id, true);
    else if (item.type === "node") toggled.set(item.node.id, false);
    else {
      if (onMember) onMember(item.node.member);
      return;
    }
    view.box = null; // the drawing changed size
    redraw();
  };
  for (const item of drawn.items) drawItem(item, { classes, group: nodes, onNode });

  const root = drawn.items.find((item) => item.node && item.node.id === snapshot.root);
  if (root && groupKey) {
    // TGDH: the root's fingerprint is the root secret's, the group key is derived
    const derived = root.node.key_fp !== groupKey.fp;
    const label = derived
      ? `group key ${groupKey.fp} · derived from root secret ${root.node.key_fp}`
      : `group key ${groupKey.fp}`;
    nodes.append(
      s("text", { x: root.x, y: root.y - 40, class: "group-key" }, label),
    );
    if (root.node.bk_fp === null && snapshot.nodes.some((n) => n.bk_fp)) {
      nodes.append(
        s("text", { x: root.x, y: root.y + 44, class: "bk" }, "no blinded key (on purpose)"),
      );
    }
  }

  const overlay = s("g", { class: "arrows" });
  const missing = drawArrows(overlay, drawn, arrows);
  const svg = s(
    "svg",
    {
      class: "tree-svg",
      "data-full": full.join(" "),
      role: "img",
      "aria-label": `key tree at epoch ${snapshot.epoch}`,
    },
    s(
      "defs",
      {},
      s(
        "marker",
        { id: "head", viewBox: "0 0 10 10", refX: 8, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" },
        s("path", { d: "M0,0 L10,5 L0,10 z", class: "arrow-head" }),
      ),
    ),
    edges,
    nodes,
    overlay,
  );
  const controls = panAndZoom(svg, view, full);
  add(
    container,
    h(
      "div",
      { class: "tree-tools" },
      button("+", () => controls.zoom(1 / 1.3), { title: "zoom in" }),
      button("−", () => controls.zoom(1.3), { title: "zoom out" }),
      button("Fit", controls.fit, { title: "show the whole tree (f)", class: "fit" }),
      button("Collapse to fit", () => {
        toggled.clear();
        view.box = null;
        redraw();
      }, { title: "undo opened and closed nodes" }),
      button("Open all", () => {
        for (const node of snapshot.nodes) {
          if (node.children.length) toggled.set(node.id, true);
        }
        view.box = null;
        redraw();
      }, { disabled: snapshot.nodes.length > 600, title: "for trees up to a few hundred members" }),
    ),
    svg,
    missing
      ? h("p", { class: "hint" }, `${missing} arrow(s) point at keys that are not in this tree.`)
      : null,
  );
  return container;
}

// the arrows a Star or LKH snapshot carries for its last batch
export function wrapArrows(snapshot) {
  return snapshot.wrap_edges.map((edge) => ({
    from: edge.wrapper,
    to: edge.payload,
    label: `{key of node ${edge.payload}} under the key of node ${edge.wrapper}`,
  }));
}

export function legend(snapshot) {
  const has = (test) => snapshot.nodes.some(test);
  const entry = (kind, text) =>
    h("span", { class: "legend-item" }, h("i", { class: `swatch ${kind}` }), text);
  return h(
    "div",
    { class: "legend" },
    entry("changed", "changed by the last batch"),
    entry("path", "path of the highlighted member"),
    has((n) => n.held) ? entry("held", "secret held") : null,
    has((n) => n.on_copath) ? entry("copath", "co-path") : null,
    has((n) => n.is_sponsor) ? entry("sponsor", "sponsor") : null,
    snapshot.wrap_edges.length ? entry("wrap", "wrap of the last batch: from wrapping key to payload") : null,
    h("span", { class: "legend-item hint" }, "click a node to close or open it, a leaf to highlight its member; drag to pan, wheel to zoom"),
  );
}
