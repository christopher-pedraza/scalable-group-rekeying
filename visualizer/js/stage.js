// Draws one instant of a scene on the 1920x1080 stage. Pure: the same scene, step
// and time always give the same picture, so pausing, stepping and replaying agree.
// A classic script (not a module), so index.html works when opened from disk.
"use strict";

window.Stage = (() => {
  const W = 1920;
  const H = 1080;
  const SANS = "Ubuntu, Inter, 'Segoe UI', 'DejaVu Sans', Helvetica, Arial, sans-serif";
  const MONO = "'DejaVu Sans Mono', Menlo, Consolas, monospace";
  const MOVE = 800; // a node sliding to its new place
  const FADE = 350;
  const FAN = 900;

  const INK = "#0f172a";
  const STATES = {
    unchanged: { fill: "#ffffff", stroke: "#475569", width: 4, tag: null, name: "Unchanged" },
    new: { fill: "#d1fae5", stroke: "#047857", width: 6, tag: "NEW", name: "Newly Computed" },
    invalid: { fill: "#fee2e2", stroke: "#dc2626", width: 6, dash: "12 7", tag: "INVALID", name: "Compromised / Invalidated" },
    sponsor: { fill: "#ede9fe", stroke: "#6d28d9", width: 8, tag: "SPONSOR", name: "Active Sponsor" },
    join: { fill: "#ffedd5", stroke: "#c2410c", width: 6, tag: "JOINING", name: "Joining / Leaving" },
    leave: { fill: "#ffedd5", stroke: "#c2410c", width: 6, dash: "12 7", tag: "LEAVING", name: null },
    left: { fill: "#f1f5f9", stroke: "#94a3b8", width: 4, dash: "10 8", tag: "LEFT", name: null },
    adversary: { fill: "#111827", stroke: "#ef4444", width: 7, tag: "ADVERSARY", name: "Adversary / Colluding", ink: "#ffffff" },
  };
  const PACKETS = {
    multicast: { color: "#1d4ed8", name: "Multicast / broadcast" },
    unicast: { color: "#0e7490", name: "Unicast" },
    oob: { color: "#64748b", name: "Out of band", dash: "14 10" },
    forged: { color: "#dc2626", name: "Malicious / forged", dash: "16 9", attack: true },
    replay: { color: "#dc2626", name: null, dash: "16 9", attack: true, as: "forged" },
    compute: { color: "#047857", name: "Local computation" },
  };
  const TONES = { neutral: "#1e293b", good: "#065f46", bad: "#991b1b", adv: "#111827" };

  // ---------- small helpers ----------

  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const unit = (v) => clamp(v, 0, 1);
  const ease = (p) => (p < 0.5 ? 2 * p * p : 1 - (-2 * p + 2) ** 2 / 2);
  const lerp = (a, b, p) => a + (b - a) * p;
  const n1 = (v) => Math.round(v * 10) / 10;
  const esc = (s) =>
    String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

  const canvas = document.createElement("canvas").getContext("2d");
  const widths = new Map();
  // "~k1.0" is a subscript: the wrapper of {payload}~wrapper
  const SUB = /~(k\d+\.\d+|wrapper)/;
  function textWidth(text, size, family = SANS, weight = 400) {
    const key = `${weight}|${size}|${family}|${text}`;
    let width = widths.get(key);
    if (width === undefined) {
      width = 0;
      String(text)
        .split(SUB)
        .forEach((part, i) => {
          canvas.font = `${weight} ${i % 2 ? size * 0.78 : size}px ${family}`;
          width += canvas.measureText(part).width;
        });
      widths.set(key, width);
    }
    return width;
  }

  function wrapText(text, maxWidth, size, family = SANS, weight = 400) {
    const lines = [];
    let line = "";
    for (const word of String(text).split(" ")) {
      const next = line ? `${line} ${word}` : word;
      if (line && textWidth(next, size, family, weight) > maxWidth) {
        lines.push(line);
        line = word;
      } else line = next;
    }
    if (line) lines.push(line);
    return lines;
  }

  function text(x, y, content, opts = {}) {
    const { size = 24, fill = INK, family = SANS, weight = 400, anchor = "start", fit, extra = "" } = opts;
    let s = size;
    if (fit) {
      const w = textWidth(content, size, family, weight);
      if (w > fit) s = (size * fit) / w;
    }
    let body = "";
    let lowered = false;
    String(content)
      .split(SUB)
      .forEach((part, i) => {
        if (i % 2) {
          body += `<tspan dy="${n1(s * 0.22)}" font-size="${n1(s * 0.78)}">${esc(part)}</tspan>`;
          lowered = true;
        } else if (lowered && part) {
          body += `<tspan dy="${n1(-s * 0.22)}">${esc(part)}</tspan>`;
          lowered = false;
        } else body += esc(part);
      });
    return (
      `<text x="${n1(x)}" y="${n1(y)}" font-family="${family}" font-size="${n1(s)}" ` +
      `font-weight="${weight}" fill="${fill}" text-anchor="${anchor}" ${extra}>${body}</text>`
    );
  }

  const rect = (x, y, w, h, opts = {}) => {
    const { r = 12, fill = "#fff", stroke = "none", width = 0, dash, extra = "" } = opts;
    return (
      `<rect x="${n1(x)}" y="${n1(y)}" width="${n1(w)}" height="${n1(h)}" rx="${r}" fill="${fill}" ` +
      `stroke="${stroke}" stroke-width="${width}"${dash ? ` stroke-dasharray="${dash}"` : ""} ${extra}/>`
    );
  };

  // marks: ok = green tick, bad = red cross, blocked = green cross (an attack
  // failed), breach = red tick (an attack worked)
  function mark(cx, cy, kind, r = 13) {
    const good = kind === "ok" || kind === "blocked";
    const tick = kind === "ok" || kind === "breach";
    const k = r / 13;
    const d = tick
      ? `M${cx - 6 * k},${cy} L${cx - 1.5 * k},${cy + 5 * k} L${cx + 7 * k},${cy - 5 * k}`
      : `M${cx - 5 * k},${cy - 5 * k} L${cx + 5 * k},${cy + 5 * k} M${cx + 5 * k},${cy - 5 * k} L${cx - 5 * k},${cy + 5 * k}`;
    return (
      `<circle cx="${n1(cx)}" cy="${n1(cy)}" r="${n1(r)}" fill="${good ? "#047857" : "#dc2626"}" stroke="#fff" stroke-width="${n1(2 * k)}"/>` +
      `<path d="${d}" fill="none" stroke="#fff" stroke-width="${n1(3.4 * k)}" stroke-linecap="round" stroke-linejoin="round"/>`
    );
  }

  // ---------- state ----------

  const emptyState = () => ({ nodes: new Map(), edges: new Map(), panels: new Map(), hud: {} });

  const cloneState = (s) => ({
    nodes: new Map([...s.nodes].map(([k, v]) => [k, { ...v }])),
    edges: new Map([...s.edges].map(([k, v]) => [k, { ...v }])),
    panels: new Map([...s.panels].map(([k, v]) => [k, { ...v, rowsAt: [...v.rowsAt] }])),
    hud: { ...s.hud },
  });

  function position(node, t) {
    if (node.movedAt === undefined || t >= node.movedAt + MOVE) return [node.x, node.y];
    const p = ease(unit((t - node.movedAt) / MOVE));
    return [lerp(node.from[0], node.x, p), lerp(node.from[1], node.y, p)];
  }

  function apply(state, action) {
    const { op, id, at, props } = action;
    if (op === "node") {
      let node = state.nodes.get(id);
      if (!node || node.deadAt !== undefined) {
        state.nodes.set(id, { x: 0, y: 0, state: "unchanged", ...props, bornAt: at });
        return;
      }
      const moved = (props.x !== undefined && props.x !== node.x) || (props.y !== undefined && props.y !== node.y);
      if (moved) {
        node.from = position(node, at);
        node.movedAt = at;
      }
      const changed = ["state", "title", "fp", "bk"].some(
        (k) => props[k] !== undefined && props[k] !== node[k] && !(k === "state" && props[k] === "unchanged"),
      );
      if (changed) node.flashAt = at;
      Object.assign(node, props);
    } else if (op === "del") {
      const node = state.nodes.get(id);
      if (node) node.deadAt = at;
    } else if (op === "edge") {
      const edge = state.edges.get(id);
      if (!edge || edge.deadAt !== undefined) state.edges.set(id, { ...props, bornAt: at });
      else Object.assign(edge, props);
    } else if (op === "deledge") {
      const edge = state.edges.get(id);
      if (edge) edge.deadAt = at;
    } else if (op === "panel") {
      const old = state.panels.get(id);
      const rowsAt = props.rows.map((row, i) =>
        old && old.rows[i] && old.rows[i].text === row.text && old.title === props.title ? old.rowsAt[i] : at,
      );
      state.panels.set(id, { ...props, rowsAt, bornAt: old ? old.bornAt : at });
    } else if (op === "delpanel") state.panels.delete(id);
    else if (op === "hud") Object.assign(state.hud, props);
  }

  // The state once a step is over: nothing is still moving or fading.
  function settle(state) {
    for (const map of [state.nodes, state.edges]) {
      for (const [id, item] of map) {
        if (item.deadAt !== undefined) map.delete(id);
        else {
          delete item.bornAt;
          delete item.movedAt;
          delete item.flashAt;
        }
      }
    }
    for (const panel of state.panels.values()) {
      panel.bornAt = undefined;
      panel.rowsAt = panel.rowsAt.map(() => undefined);
    }
  }

  // The state at the start of every step.
  function prepare(scene) {
    const state = emptyState();
    for (const action of scene.initial) apply(state, action);
    settle(state);
    const starts = [];
    for (const step of scene.steps) {
      starts.push(cloneState(state));
      for (const action of step.actions) apply(state, action);
      settle(state);
    }
    return starts;
  }

  // ---------- nodes ----------

  // heights of a node's rows at full size
  const ROW = { title: 38, line: 30, fp: 30, bk: 33, pad: 16 };
  const rows = (node) =>
    ROW.pad + ROW.title + ROW.line * (node.lines?.length ?? 0) + (node.fp ? ROW.fp : 0) + (node.bk ? ROW.bk : 0);

  function size(node) {
    const k = node.s ?? 1;
    const w = node.w ?? (node.kind === "ctrl" ? 240 : 198 * k);
    let h = rows(node) * k;
    if (node.kind === "ctrl") h = Math.max(h, 84);
    return [w, h];
  }

  function drawNode(node, t) {
    const [x, y] = position(node, t);
    const [w, h] = size(node);
    const style = STATES[node.state] ?? STATES.unchanged;
    const ink = style.ink ?? INK;
    let opacity = node.bornAt === undefined ? 1 : unit((t - node.bornAt) / FADE);
    if (node.deadAt !== undefined) opacity = 1 - unit((t - node.deadAt) / FADE);
    if (opacity <= 0) return "";
    if (node.state === "left") opacity *= 0.75;
    const left = x - w / 2;
    const top = y - h / 2;
    const out = [`<g data-node="${esc(node.title ?? "")}" opacity="${n1(opacity * 100) / 100}">`];
    if (node.flashAt !== undefined) {
      const p = unit((t - node.flashAt) / 900);
      if (p < 1) {
        const grow = 8 + 26 * p;
        out.push(
          rect(left - grow, top - grow, w + 2 * grow, h + 2 * grow, {
            r: 24, fill: "none", stroke: style.stroke, width: 6 * (1 - p), extra: `opacity="${(1 - p).toFixed(2)}"`,
          }),
        );
      }
    }
    const ctrl = node.kind === "ctrl" && node.state === "unchanged";
    out.push(
      rect(left, top, w, h, {
        r: node.kind === "member" ? 22 : 10,
        fill: ctrl ? "#e2e8f0" : style.fill,
        stroke: ctrl ? INK : style.stroke,
        width: style.width,
        dash: style.dash,
      }),
    );
    const fit = w - 14;
    const k = node.s ?? 1;
    // rows are centred in the box
    let line = top + (h - rows(node) * k) / 2 + 40 * k;
    out.push(text(x, line, node.title ?? "", { size: 33 * k, weight: 700, anchor: "middle", fill: ink, fit }));
    for (const extra of node.lines ?? []) {
      line += ROW.line * k;
      out.push(text(x, line, extra, { size: 25 * k, weight: 500, anchor: "middle", fill: ink, fit }));
    }
    if (node.fp) {
      line += ROW.fp * k;
      const fs = 23 * k;
      out.push(text(x, line, node.fp, { size: fs, family: MONO, weight: 700, anchor: "middle", fill: ink, fit }));
      if (node.state === "invalid") {
        const half = Math.min(textWidth(node.fp, fs, MONO, 700), fit) / 2 + 5;
        out.push(`<path d="M${n1(x - half)},${n1(line - fs * 0.35)} H${n1(x + half)}" stroke="#b91c1c" stroke-width="4"/>`);
      }
    }
    if (node.bk) {
      line += ROW.bk * k;
      const fs = 22 * k;
      const bw = Math.min(textWidth(node.bk, fs, MONO, 700) + 14, w - 8);
      out.push(rect(x - bw / 2, line - fs - 1, bw, fs * 1.35, { r: 6, fill: "#1d4ed8" }));
      out.push(text(x, line, node.bk, { size: fs, family: MONO, weight: 700, anchor: "middle", fill: "#fff", fit: w - 18 }));
    }
    const tag = node.tag ?? style.tag;
    if (tag) {
      const tw = textWidth(tag, 20, SANS, 700) + 20;
      const color = node.state === "unchanged" ? "#334155" : node.state === "adversary" ? "#dc2626" : style.stroke;
      out.push(rect(x - tw / 2, top - 20, tw, 28, { r: 14, fill: color, stroke: "#fff", width: 2 }));
      out.push(text(x, top + 1, tag, { size: 20, weight: 700, anchor: "middle", fill: "#fff" }));
    }
    out.push("</g>");
    return out.join("");
  }

  function drawEdges(state, t) {
    let out = "";
    for (const edge of state.edges.values()) {
      const a = state.nodes.get(edge.a);
      const b = state.nodes.get(edge.b);
      if (!a || !b) continue;
      let opacity = edge.bornAt === undefined ? 1 : unit((t - edge.bornAt) / FADE);
      for (const end of [edge, a, b]) {
        if (end.deadAt !== undefined) opacity *= 1 - unit((t - end.deadAt) / FADE);
      }
      for (const end of [a, b]) if (end.bornAt !== undefined) opacity *= unit((t - end.bornAt) / FADE);
      if (opacity <= 0) continue;
      const [x1, y1] = position(a, t);
      const [x2, y2] = position(b, t);
      const channel = edge.style === "channel";
      out +=
        `<line x1="${n1(x1)}" y1="${n1(y1)}" x2="${n1(x2)}" y2="${n1(y2)}" stroke="${channel ? "#cbd5e1" : "#94a3b8"}" ` +
        `stroke-width="${channel ? 4 : 6}" opacity="${opacity.toFixed(2)}"${channel ? ' stroke-dasharray="6 10"' : ""}/>`;
    }
    return out;
  }

  // ---------- packets ----------

  // the node ids on the way from one node to another along the tree edges
  function treeRoute(state, from, to) {
    const next = new Map();
    for (const edge of state.edges.values()) {
      if (edge.deadAt !== undefined || edge.style === "channel") continue;
      for (const [a, b] of [[edge.a, edge.b], [edge.b, edge.a]]) {
        if (!next.has(a)) next.set(a, []);
        next.get(a).push(b);
      }
    }
    const came = new Map([[from, null]]);
    const queue = [from];
    for (let i = 0; i < queue.length; i++) {
      for (const n of next.get(queue[i]) ?? []) {
        if (!came.has(n)) {
          came.set(n, queue[i]);
          queue.push(n);
        }
      }
    }
    if (!came.has(to)) return [from, to];
    const route = [];
    for (let at = to; at !== null; at = came.get(at)) route.unshift(at);
    return route;
  }

  function resolve(state, point, t) {
    if (Array.isArray(point)) return point;
    const node = state.nodes.get(point);
    return node ? position(node, t) : null;
  }

  function along(points, p) {
    const lengths = points.slice(1).map((q, i) => Math.hypot(q[0] - points[i][0], q[1] - points[i][1]));
    let rest = p * lengths.reduce((a, b) => a + b, 0);
    const done = [points[0]];
    for (let i = 0; i < lengths.length; i++) {
      if (rest <= lengths[i] || i === lengths.length - 1) {
        const q = lengths[i] ? unit(rest / lengths[i]) : 1;
        const here = [lerp(points[i][0], points[i + 1][0], q), lerp(points[i][1], points[i + 1][1], q)];
        done.push(here);
        return { here, done };
      }
      rest -= lengths[i];
      done.push(points[i + 1]);
    }
    return { here: points[0], done };
  }

  const polyline = (points, style, width, opacity) =>
    `<polyline points="${points.map((p) => `${n1(p[0])},${n1(p[1])}`).join(" ")}" fill="none" stroke="${style.color}" ` +
    `stroke-width="${width}" stroke-linecap="round" stroke-linejoin="round" opacity="${opacity}"` +
    `${style.dash ? ` stroke-dasharray="${style.dash}"` : ""}/>`;

  function envelope(x, y, style) {
    return (
      `<circle cx="${n1(x)}" cy="${n1(y)}" r="19" fill="${style.color}" stroke="#fff" stroke-width="4"/>` +
      `<path d="M${n1(x - 10)},${n1(y - 7)} h20 v14 h-20 z M${n1(x - 10)},${n1(y - 7)} l10,8 l10,-8" fill="none" stroke="#fff" stroke-width="2.6" stroke-linejoin="round"/>`
    );
  }

  function drawPackets(state, packets, t) {
    let trails = "";
    let dots = "";
    let labels = "";
    let stamps = "";
    for (const packet of packets) {
      if (t < packet.at) continue;
      const points = packet.path.map((p) => resolve(state, p, t)).filter(Boolean);
      if (points.length < 2) continue;
      const style = PACKETS[packet.kind];
      const p = ease(unit((t - packet.at) / packet.dur));
      const { here, done } = along(points, p);
      const arrived = t >= packet.at + packet.dur;
      trails += polyline(done, style, 8, arrived ? 0.4 : 0.8);

      const end = packet.path[packet.path.length - 1];
      if (arrived) {
        for (const target of packet.fan) {
          const source = typeof end === "string" ? end : packet.fanFrom;
          const names = source ? treeRoute(state, source, target) : [end, target];
          const route = names.map((n) => resolve(state, n, t)).filter(Boolean);
          if (route.length < 2) continue;
          const q = ease(unit((t - packet.at - packet.dur) / FAN));
          const fan = along(route, q);
          trails += polyline(fan.done, style, 5, 0.45);
          // a dot stops just above the member it reaches, so it hides no text
          const node = state.nodes.get(target);
          const lift = node ? size(node)[1] / 2 + 30 : 0;
          const rise = unit((q - 0.7) / 0.3);
          dots += `<circle cx="${n1(fan.here[0])}" cy="${n1(fan.here[1] - lift * rise)}" r="11" fill="${style.color}" stroke="#fff" stroke-width="3"/>`;
        }
      }

      if (packet.kind === "compute") {
        if (!arrived) dots += `<circle cx="${n1(here[0])}" cy="${n1(here[1])}" r="13" fill="${style.color}" stroke="#fff" stroke-width="3"/>`;
        continue;
      }
      const gone = unit((t - packet.at - packet.dur) / 350);
      if (gone < 1) dots += `<g opacity="${(1 - gone).toFixed(2)}">${envelope(here[0], here[1], style)}</g>`;

      if (packet.lines.length) {
        const lines = style.attack && packet.kind === "forged" ? [`⚠ ${packet.lines[0]}`, ...packet.lines.slice(1)] : packet.lines;
        const w = Math.max(...lines.map((l) => textWidth(l, 25, MONO, 700))) + 22;
        const h = 32 * lines.length + 12;
        const target = typeof end === "string" ? state.nodes.get(end) : null;
        const box = target ? size(target) : [0, 0];
        // "right" rests beside the node, for the root, which has no room above it
        const rest =
          packet.dock === "right"
            ? [box[0] / 2 + w / 2 + 24, 0]
            : (packet.dock ?? [0, -(box[1] / 2 + h / 2 + 30)]);
        const travel = [0, -(h / 2 + 27)];
        const q = unit((p - 0.7) / 0.3);
        const cx = clamp(here[0] + lerp(travel[0], rest[0], q), w / 2 + 8, W - w / 2 - 8);
        const cy = clamp(here[1] + lerp(travel[1], rest[1], q), 178 + h / 2, 908 - h / 2);
        const fade = unit((t - packet.at) / 200);
        labels += `<g opacity="${fade.toFixed(2)}">`;
        labels += rect(cx - w / 2, cy - h / 2, w, h, {
          r: 10, fill: style.color, stroke: "#fff", width: 3, dash: style.attack ? "9 5" : undefined,
        });
        lines.forEach((line, i) => {
          labels += text(cx, cy - h / 2 + 32 * i + 31, line, { size: 25, family: MONO, weight: 700, anchor: "middle", fill: "#fff" });
        });
        labels += "</g>";
      }

      if (packet.result && arrived) {
        const q = unit((t - packet.at - packet.dur) / 300);
        const node = typeof end === "string" ? state.nodes.get(end) : null;
        const h = node ? size(node)[1] : 40;
        const kind = style.attack ? (packet.result === "ok" ? "breach" : "blocked") : packet.result;
        const below = Math.min(here[1] + h / 2 + 14, 884);
        stamps += mark(here[0], below, kind, 27 * (1.6 - 0.6 * q));
      }
    }
    return { trails, front: dots + labels + stamps };
  }

  // ---------- panels, header, legend, caption ----------

  function panelRows(panel, width, size) {
    return panel.rows.map((row) => wrapText(row.text, width - (row.mark ? 62 : 32), size, SANS, 500));
  }

  function drawPanel(panel, t) {
    const overlay = panel.overlay;
    const fontSize = overlay ? 32 : 25;
    const lineHeight = overlay ? 42 : 32;
    const w = overlay ? 1480 : panel.w;
    const wrapped = panelRows(panel, w - (overlay ? 40 : 0), fontSize);
    const head = overlay ? 76 : 46;
    const gap = overlay ? 18 : 9;
    const h = head + gap + wrapped.reduce((sum, lines) => sum + lines.length * lineHeight + gap, 0) + 4;
    const x = overlay ? (W - w) / 2 : panel.x;
    const y = overlay ? Math.max(184, 543 - h / 2) : panel.y;
    const born = panel.bornAt === undefined ? 1 : unit((t - panel.bornAt) / FADE);
    const tone = TONES[panel.tone] ?? TONES.neutral;
    let out = `<g data-panel="${esc(panel.title)}" opacity="${born.toFixed(2)}">`;
    if (overlay) out += rect(0, 170, W, 744, { r: 0, fill: "#0f172a", extra: 'opacity="0.62"' });
    out += rect(x, y, w, h, { r: 14, fill: "#ffffff", stroke: tone, width: overlay ? 7 : 4 });
    out += rect(x, y, w, head, { r: 14, fill: tone });
    out += rect(x, y + head - 14, w, 14, { r: 0, fill: tone });
    out += text(overlay ? x + w / 2 : x + 16, y + (overlay ? 52 : 32), panel.title, {
      size: overlay ? 42 : 25, weight: 700, fill: "#fff", anchor: overlay ? "middle" : "start", fit: w - 30,
    });
    let line = y + head + gap;
    wrapped.forEach((lines, i) => {
      const row = panel.rows[i];
      const at = panel.rowsAt[i];
      const shown = at === undefined ? 1 : unit((t - at - (overlay ? 450 * i : 0)) / FADE);
      const left = x + (overlay ? 34 : 16);
      out += `<g opacity="${shown.toFixed(2)}">`;
      if (row.mark) out += mark(left + 12, line + lineHeight / 2, row.mark, overlay ? 17 : 13);
      lines.forEach((part, j) => {
        out += text(left + (row.mark ? (overlay ? 46 : 34) : 0), line + lineHeight * (j + 0.74), part, {
          size: fontSize, weight: 500, fit: w - (row.mark ? 70 : 32),
        });
      });
      out += "</g>";
      line += lines.length * lineHeight + gap;
    });
    return `${out}</g>`;
  }

  function drawHeader(scene, hud) {
    let out = rect(0, 0, W, 112, { r: 0, fill: "#f8fafc" });
    let right = W - 36;
    if (hud.epoch !== undefined) {
      const epoch = `Epoch ${hud.epoch}`;
      const key = hud.key ? `Group key  ${hud.key}` : "";
      const ew = textWidth(epoch, 30, SANS, 700) + 36;
      out += rect(right - ew, 14, ew, 46, { r: 10, fill: INK });
      out += text(right - ew / 2, 48, epoch, { size: 30, weight: 700, fill: "#fff", anchor: "middle" });
      out += text(right, 97, key, { size: 23, family: MONO, weight: 700, anchor: "end" });
      right -= Math.max(ew, textWidth(key, 23, MONO, 700)) + 30;
    }
    if (hud.badge) {
      const bw = textWidth(hud.badge, 24, SANS, 700) + 36;
      const color = hud.tone === "bad" ? "#b91c1c" : "#047857";
      const bx = W - 36 - (hud.epoch !== undefined ? textWidth(`Epoch ${hud.epoch}`, 30, SANS, 700) + 58 : 0) - bw;
      out += rect(bx, 14, bw, 46, { r: 23, fill: color });
      out += text(bx + bw / 2, 46, hud.badge, { size: 24, weight: 700, fill: "#fff", anchor: "middle" });
      right = Math.min(right, bx - 24);
    }
    out += text(36, 58, scene.title, { size: 48, weight: 700, fit: (hud.badge ? right : 1360) - 36 });
    out += text(36, 97, scene.subtitle, { size: 23, fill: "#475569", weight: 500, fit: 1330 });
    return out;
  }

  function drawLegend(scene) {
    const used = new Set(
      scene.steps.flatMap((s) => s.actions.filter((a) => a.op === "packet").map((a) => PACKETS[a.kind].as ?? a.kind)),
    );
    const entries = [
      ...Object.values(STATES).filter((s) => s.name).map((s) => ({ node: s, name: s.name })),
      ...Object.entries(PACKETS).filter(([k, p]) => p.name && used.has(k)).map(([, p]) => ({ packet: p, name: p.name })),
    ];
    let size = 22;
    let widthsOf;
    let spare;
    do {
      widthsOf = entries.map((e) => 44 + textWidth(e.name, size, SANS, 600));
      spare = W - 56 - widthsOf.reduce((a, b) => a + b, 0);
      size -= 1;
    } while (spare < 14 * (entries.length - 1) && size > 14);
    size += 1;
    const gap = Math.min(44, spare / (entries.length - 1));
    let x = 28 + (spare - gap * (entries.length - 1)) / 2;
    let out = `<path d="M0,112 H${W} M0,168 H${W}" stroke="#cbd5e1" stroke-width="2"/>`;
    entries.forEach((e, i) => {
      if (e.node) {
        const s = e.node;
        out += rect(x, 127, 32, 26, { r: 7, fill: s.fill, stroke: s.stroke, width: 4, dash: s.dash ? "7 4" : undefined });
      } else {
        const p = e.packet;
        out += `<line x1="${n1(x)}" y1="140" x2="${n1(x + 34)}" y2="140" stroke="${p.color}" stroke-width="7" stroke-dasharray="${p.dash ? "9 4" : "none"}"/>`;
        out += `<circle cx="${n1(x + 17)}" cy="140" r="9" fill="${p.color}"/>`;
      }
      out += text(x + 42, 147, e.name, { size, weight: 600 });
      x += widthsOf[i] + gap;
    });
    return out;
  }

  function drawCaption(scene, index) {
    const caption = scene.steps[index].caption;
    let out = rect(0, 914, W, H - 914, { r: 0, fill: "#0f172a" });
    const chip = `${index + 1}/${scene.steps.length}`;
    out += rect(28, 940, 168, 100, { r: 16, fill: "#1d4ed8" });
    out += text(112, 974, "STEP", { size: 24, weight: 700, fill: "#dbeafe", anchor: "middle" });
    out += text(112, 1022, chip, { size: 44, weight: 700, fill: "#fff", anchor: "middle" });
    let size = 36;
    let lines = wrapText(caption, 1660, size, SANS, 500);
    while (lines.length > 3 && size > 26) {
      size -= 2;
      lines = wrapText(caption, 1660, size, SANS, 500);
    }
    const height = size * 1.25;
    const top = 997 - (height * lines.length) / 2;
    lines.forEach((line, i) => {
      out += text(224, top + height * (i + 0.76), line, { size, weight: 500, fill: "#fff" });
    });
    return out;
  }

  // ---------- a frame ----------

  function frame(scene, starts, index, t) {
    const step = scene.steps[index];
    const state = cloneState(starts[index]);
    const packets = [];
    for (const action of step.actions) {
      if (action.at > t) break;
      if (action.op === "packet") packets.push(action);
      else apply(state, action);
    }
    const nodes = [...state.nodes.values()].map((n) => drawNode(n, t)).join("");
    const drawn = drawPackets(state, packets, t);
    const panels = [...state.panels.values()];
    // layers: the top bar, the animation, the caption. The first and last rarely
    // change, so the page can leave them alone from one frame to the next
    return [
      rect(0, 0, W, H, { r: 0, fill: "#ffffff" }) + drawHeader(scene, state.hud) + drawLegend(scene),
      drawEdges(state, t) +
        drawn.trails +
        nodes +
        panels.filter((p) => !p.overlay).map((p) => drawPanel(p, t)).join("") +
        drawn.front +
        panels.filter((p) => p.overlay).map((p) => drawPanel(p, t)).join(""),
      drawCaption(scene, index),
    ];
  }

  return { prepare, frame };
})();
