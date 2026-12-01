// The same events on Star, LKH and TGDH.

import { add, api, badge, button, h, table } from "../dom.js";
import { chart, seriesLegend } from "../charts.js";
import { exportButtons } from "../export.js";
import { treeView, wrapArrows } from "../tree.js";
import { COSTS, costColumns } from "./common.js";

function trees(app, schemes) {
  return h(
    "div",
    { class: "columns three" },
    schemes.map((entry) => {
      const name = entry.scheme.toUpperCase();
      if (!entry.snapshot) {
        return h("div", { class: "scheme-tree" }, h("h4", {}, name),
          h("p", { class: "missing" }, entry.error ?? entry.snapshot_error ?? "no tree"));
      }
      if (!app.ui.compareTrees.has(entry.scheme)) app.ui.compareTrees.set(entry.scheme, { toggled: new Map(), view: {} });
      const kept = app.ui.compareTrees.get(entry.scheme);
      const size = `${entry.snapshot.epoch}:${entry.snapshot.nodes.length}`;
      if (kept.view.size !== size) kept.view = { size };
      return h("div", { class: "scheme-tree" },
        h("h4", {}, `${name} `, badge(entry.supports_batch ? "batches" : "one event at a time", "")),
        treeView(entry.snapshot, { ...kept, budget: 12, arrows: wrapArrows(entry.snapshot) }));
    }),
  );
}

export async function comparePage(app, root) {
  const data = await api("/api/compare");
  const { schemes, labels } = data;
  const series = (pick) =>
    schemes.map((entry) => ({
      name: entry.scheme.toUpperCase(),
      kind: entry.scheme,
      values: labels.map((_, i) => (entry.rows[i] ? pick(entry.rows[i].cost) : null)),
    }));
  const cumulative = app.ui.chart === "cumulative";
  const running = (values) => {
    let sum = 0;
    return values.map((v) => (v === null ? null : (sum += v)));
  };

  const panels = h("div", {});
  for (const [group, fields] of COSTS) {
    const isHeight = group === "Tree";
    panels.append(
      h("section", { class: "panel" },
        h("h3", {}, group, cumulative && !isHeight ? " · cumulative" : " · per event"),
        h("div", { class: "charts" },
          fields.map(([name, label]) => {
            let lines = series((cost) => cost[name]);
            if (cumulative && !isHeight) lines = lines.map((l) => ({ ...l, values: running(l.values) }));
            const holder = chart({
              title: label,
              labels,
              series: lines,
              type: cumulative || isHeight ? "lines" : "bars",
            });
            holder.append(exportButtons(app, () => holder.querySelector("svg"), `compare-${name}`));
            return holder;
          }))),
    );
  }

  const events = table(
    ["event", "label", ...schemes.flatMap((s) => [`${s.scheme}: applied`, "messages", "bytes", "wraps", "exp. total", "exp. serial", "height"])],
    labels.map((label, i) => [
      i + 1,
      label,
      ...schemes.flatMap((s) => {
        const row = s.rows[i];
        if (!row) return ["—", "—", "—", "—", "—", "—", "—"];
        const c = row.cost;
        return [row.mode, c.messages_multicast + c.messages_unicast, c.bytes_on_wire, c.wraps, c.modexp_total, c.modexp_serial, c.height];
      }),
    ]),
    { class: "costs wide" },
  );

  const written = (text) => (text ? text : h("em", { class: "missing" }, "not written yet"));
  add(
    root,
    h("h2", {}, "Compare the schemes"),
    h("p", {}, `This group's ${labels.length} event(s), replayed on every scheme with seed ${data.setup.seed}, ${data.setup.n} initial members, LKH degree ${data.setup.degree}, no fault. Add events with the side panel.`),
    schemes.filter((s) => s.error).map((s) => h("p", { class: "missing" }, `${s.scheme.toUpperCase()}: ${s.error}`)),
    h("h3", {}, "Trees after the last event"),
    trees(app, schemes),
    h("h3", {}, "Building the initial group (not in the charts)"),
    costColumns(schemes.map((s) => [s.scheme.toUpperCase(), s.init ?? null, null])),
  );
  if (!labels.length) {
    root.append(h("p", {}, "No events yet: join or remove members to compare costs."));
  } else {
    root.append(
      h("div", { class: "toolbar" },
        button("Per event", () => {
          app.ui.chart = "events";
          app.renderView();
        }, { "aria-pressed": String(!cumulative) }),
        button("Cumulative", () => {
          app.ui.chart = "cumulative";
          app.renderView();
        }, { "aria-pressed": String(cumulative) }),
        seriesLegend(series(() => 0))),
      h("p", { class: "hint" }, "Symmetric-key work and modular exponentiations are different units: separate charts, never added. Where an event covers several epochs, counts are added over them."),
      panels,
      h("h3", {}, "The same numbers as a table, with how each event was applied"),
      events,
    );
  }
  const quality = data.table;
  root.append(
    h("h3", {}, "Qualitative comparison"),
    table(
      ["", ...quality.columns.map((c) => c.toUpperCase())],
      quality.rows.map((row) => [row.label, ...quality.columns.map((c) => written(row[c]))]),
    ),
    h("p", { class: "hint" }, "Text from ui/data/comparison.json, which you write."),
  );
}
