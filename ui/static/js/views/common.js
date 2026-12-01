// Pieces shared by several tabs.

import { badge, button, h, select, table, who } from "../dom.js";

// EventCost fields, in two groups that are never added together
export const COSTS = [
  ["Messages and size", [
    ["messages_multicast", "multicast messages"],
    ["messages_unicast", "unicast messages"],
    ["bytes_on_wire", "bytes on wire"],
  ]],
  ["Symmetric-key work", [
    ["wraps", "wraps"],
    ["key_encryptions", "key encryptions"],
    ["unwraps", "unwraps"],
  ]],
  ["Public-key work (modular exponentiations)", [
    ["modexp_total", "total"],
    ["modexp_serial", "serial"],
  ]],
  ["Tree", [["height", "height after"]]],
];

const show = (value) => (value === null || value === undefined ? "—" : value.toLocaleString("en-US"));

// columns: [[name, cost row or null, error]]
export function costColumns(columns) {
  const rows = [];
  for (const [group, fields] of COSTS) {
    rows.push(h("tr", { class: "group" }, h("th", { colspan: columns.length + 1 }, group)));
    for (const [name, label] of fields) {
      rows.push([label, ...columns.map(([, cost]) => show(cost?.[name]))]);
    }
  }
  return h(
    "div",
    {},
    table(["", ...columns.map(([name]) => name)], rows, { class: "costs" }),
    columns
      .filter(([, , error]) => error)
      .map(([name, , error]) => h("p", { class: "hint" }, `${name}: ${error}`)),
  );
}

const GAME_NAMES = {
  collusion: "Collusion",
  forged_rekey: "Forged rekey",
  leaked_key: "Leaked group key",
};

export function epochLink(app, epoch) {
  return button(`e${epoch}`, () => {
    app.ui.tab = "tree";
    app.selectEpoch(epoch);
  }, { class: "link", title: "show this epoch's tree" });
}

// A game played with signing on and off, as games.py reported it.
export function gameRuns(app, game) {
  return h(
    "div",
    { class: "game" },
    h("h4", {}, GAME_NAMES[game.name] ?? game.name),
    h(
      "div",
      { class: "columns" },
      game.runs.map((run) => {
        const title = `signing ${run.sign ? "on" : "off"}${run.current ? " (this group)" : ""}`;
        if (run.error) {
          return h("div", { class: "result" }, h("h5", {}, title), h("p", { class: "warning" }, `not played: ${run.error}`));
        }
        const { adversary_won: won, detail, epochs_broken: broken } = run.result;
        return h(
          "div",
          { class: `result ${won ? "bad" : "good"}` },
          h("h5", {}, title),
          h("p", {}, badge(won ? "✕ adversary won" : "✓ adversary lost", won ? "bad" : "good")),
          h("p", {}, detail),
          broken.length
            ? h("p", {}, "epochs broken: ", broken.map((e) => (e <= (app.session?.epoch ?? -1) ? epochLink(app, e) : h("span", {}, ` e${e} (on the copy) `))))
            : null,
        );
      }),
    ),
  );
}

export function epochPicker(app, onchange = (e) => app.selectEpoch(e)) {
  const last = app.session.epoch;
  const epoch = app.epoch();
  return h(
    "span",
    { class: "row" },
    button("◀", () => onchange(epoch - 1), { disabled: epoch === 0, title: "previous epoch" }),
    select(
      app.state.timeline.map((t) => [t.epoch, `epoch ${t.epoch}`]),
      epoch,
      (v) => onchange(Number(v)),
    ),
    button("▶", () => onchange(epoch + 1), { disabled: epoch === last, title: "next epoch" }),
    button("Latest", () => onchange(last), { disabled: epoch === last }),
  );
}

// [value, label] for everyone who has ever been a member
export function memberOptions(app) {
  const members = new Set(app.session.members);
  return app.people().map((m) => [String(m), `u${m}${members.has(m) ? "" : " (former)"}`]);
}

export const sender = (message) =>
  `${who(message.sender)} → ${message.recipient === null ? "group (multicast)" : `u${message.recipient} (unicast)`}`;

// Asks about each viewer in turn (one closure at a time on the server).
export async function oneByOne(app, viewers, alive, done) {
  for (const viewer of viewers) {
    if (!alive()) return;
    try {
      const answer = await app.access(viewer);
      if (alive()) done(viewer, answer);
    } catch (error) {
      if (alive()) done(viewer, null, error);
    }
  }
}

// How many people to compute without being asked: closures are slow in large groups
// and with the 2048-bit group.
export function automatic(app) {
  return app.session.setup.group === "2048" ? 8 : 48;
}
