// Grouped bars (per event) and lines (cumulative), one measure and one axis each.
// A series keeps its colour whatever else is shown; every value is also in a table.

import { h, s } from "./dom.js";

const WIDTH = 520;
const HEIGHT = 220;
const PLOT = { left: 52, right: 12, top: 10, bottom: 26 };

// round tick values from 0 up to at least max
export function ticks(max, count = 4) {
  if (!(max > 0)) return [0, 1];
  const raw = max / count;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].find((m) => m * power >= raw) * power;
  const whole = Math.max(step, 1);
  const values = [0];
  while (values[values.length - 1] < max) values.push(values[values.length - 1] + whole);
  return values;
}

const short = (value) =>
  value >= 1e6 ? `${+(value / 1e6).toFixed(1)}M`
    : value >= 1e4 ? `${+(value / 1e3).toFixed(1)}K`
      : value.toLocaleString("en-US");

// A bar with its top corners rounded, standing on the baseline.
function bar(x, y, width, base) {
  const r = Math.min(4, width / 2, base - y);
  return `M${x},${base} V${y + r} Q${x},${y} ${x + r},${y} H${x + width - r} Q${x + width},${y} ${x + width},${y + r} V${base} Z`;
}

// series: [{name, kind, values: [number or null]}]; labels: one per x position
export function chart({ title, labels, series, type = "bars" }) {
  const shown = series.filter((entry) => entry.values.some((v) => v !== null));
  const max = Math.max(0, ...shown.flatMap((e) => e.values.filter((v) => v !== null)));
  const values = ticks(max);
  const top = values[values.length - 1];
  const inner = WIDTH - PLOT.left - PLOT.right;
  const base = HEIGHT - PLOT.bottom;
  const y = (value) => base - (value / top) * (base - PLOT.top);
  const slot = inner / Math.max(labels.length, 1);
  const centre = (i) => PLOT.left + slot * (i + 0.5);

  const grid = values.map((value) =>
    s(
      "g",
      {},
      s("line", { x1: PLOT.left, x2: WIDTH - PLOT.right, y1: y(value), y2: y(value), class: value ? "grid" : "axis" }),
      s("text", { x: PLOT.left - 6, y: y(value) + 4, class: "tick y" }, short(value)),
    ),
  );
  const every = Math.ceil(labels.length / 16) || 1;
  const names = labels.map((_, i) =>
    i % every
      ? null
      : s("text", { x: centre(i), y: base + 16, class: "tick x" }, `${i + 1}`),
  );

  const marks = [];
  if (type === "bars") {
    const gap = 2;
    const width = Math.max(
      1,
      Math.min(24, (slot * 0.8 - gap * (shown.length - 1)) / Math.max(shown.length, 1)),
    );
    const group = width * shown.length + gap * (shown.length - 1);
    shown.forEach((entry, k) => {
      entry.values.forEach((value, i) => {
        if (value === null || value === 0) return;
        const x = centre(i) - group / 2 + k * (width + gap);
        marks.push(s("path", { d: bar(x, y(value), width, base), class: `bar ${entry.kind}` }));
      });
    });
  } else {
    for (const entry of shown) {
      const points = entry.values
        .map((v, i) => (v === null ? null : [centre(i), y(v)]))
        .filter(Boolean);
      marks.push(
        s("polyline", { points: points.map((p) => p.join(",")).join(" "), class: `line ${entry.kind}` }),
      );
      if (points.length <= 30) {
        for (const [cx, cy] of points) {
          marks.push(s("circle", { cx, cy, r: 4, class: `dot ${entry.kind}` }));
        }
      }
    }
  }

  const tip = h("div", { class: "tooltip", hidden: true });
  const cross = s("line", { y1: PLOT.top, y2: base, class: "crosshair", visibility: "hidden" });
  const show = (i) => {
    tip.replaceChildren(
      h("strong", {}, `event ${i + 1}: ${labels[i]}`),
      ...shown.map((entry) =>
        h(
          "div",
          {},
          h("i", { class: `key-line ${entry.kind}` }),
          h("b", {}, entry.values[i] === null ? "—" : entry.values[i].toLocaleString("en-US")),
          ` ${entry.name}`,
        ),
      ),
    );
    tip.hidden = false;
    tip.style.left = `${(centre(i) / WIDTH) * 100}%`;
    tip.classList.toggle("flip", i > labels.length / 2);
    cross.setAttribute("x1", centre(i));
    cross.setAttribute("x2", centre(i));
    cross.setAttribute("visibility", "visible");
  };
  const hide = () => {
    tip.hidden = true;
    cross.setAttribute("visibility", "hidden");
  };
  const hits = labels.map((label, i) =>
    s("rect", {
      x: centre(i) - slot / 2, y: PLOT.top, width: slot, height: base - PLOT.top,
      class: "hit", tabindex: 0, "aria-label": `event ${i + 1}: ${label}`,
      onpointerenter: () => show(i), onfocus: () => show(i),
      onpointerleave: hide, onblur: hide,
    }),
  );

  return h(
    "figure",
    { class: "chart" },
    h("figcaption", {}, title),
    h(
      "div",
      { class: "plot" },
      s(
        "svg",
        { viewBox: `0 0 ${WIDTH} ${HEIGHT}`, role: "img", "aria-label": title },
        grid, names, cross, marks, hits,
      ),
      tip,
    ),
  );
}

export function seriesLegend(series) {
  return h(
    "div",
    { class: "legend" },
    series.map((entry) =>
      h("span", { class: "legend-item" }, h("i", { class: `swatch ${entry.kind}` }), entry.name),
    ),
  );
}
