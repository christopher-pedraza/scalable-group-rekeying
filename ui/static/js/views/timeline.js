// Every epoch with its events, messages, costs and verifier result: the strip under
// the page and the full table.

import { badge, button, eventsText, h, table, who } from "../dom.js";

// what the verifier says about one epoch
export function epochMark(app, epoch) {
  const verifier = app.state.verifier;
  const found = verifier.violations.filter((v) => v.epoch === epoch).length;
  if (found) return badge(`✕ ${found}`, "bad", `${found} violation(s) concern this epoch`);
  if (verifier.error) return badge("! error", "bad", verifier.error);
  if (verifier.checked_through < epoch) {
    return badge("? partial", "warn", "state checks passed; secrecy and key reuse not checked yet");
  }
  return badge("✓", "good", "no violation concerns this epoch");
}

const publicKey = (cost) => (cost.modexp_total ? ` · exp ${cost.modexp_total} (serial ${cost.modexp_serial})` : "");
const symmetric = (cost) => (cost.wraps ? ` · ${cost.wraps} wraps` : "");

export function timelineStrip(app) {
  const current = app.epoch();
  return h(
    "ol",
    { class: "strip" },
    app.state.timeline.map((entry) => {
      const cost = entry.cost;
      return h(
        "li",
        {},
        h(
          "button",
          {
            type: "button",
            class: entry.epoch === current ? "chip current" : "chip",
            onclick: () => {
              // these tabs follow the chosen epoch; elsewhere, show the tree
              if (!["tree", "inspector", "perspectives"].includes(app.ui.tab)) app.ui.tab = "tree";
              app.selectEpoch(entry.epoch);
            },
            title: `epoch ${entry.epoch}: the tree at this time`,
          },
          h("span", { class: "row" }, h("strong", {}, `e${entry.epoch}`), epochMark(app, entry.epoch)),
          h("span", {}, eventsText(entry.events, entry.epoch)),
          h("small", {}, `${entry.messages} msg · ${cost.bytes_on_wire.toLocaleString("en-US")} B${symmetric(cost)}${publicKey(cost)}`),
        ),
      );
    }),
  );
}

export async function timelinePage(app, root) {
  const found = app.state.verifier.violations;
  const rows = app.state.timeline.map((entry) => {
    const cost = entry.cost;
    const go = (tab) => () => {
      app.ui.tab = tab;
      app.selectEpoch(entry.epoch);
    };
    const violations = found.filter((v) => v.epoch === entry.epoch);
    return h(
      "tr",
      { class: entry.epoch === app.epoch() ? "current" : "" },
      [
        button(`e${entry.epoch}`, go("tree"), { class: "link", title: "tree at this time" }),
        eventsText(entry.events, entry.epoch),
        entry.mode,
        entry.members.length,
        button(`${entry.messages}`, go("inspector"), { class: "link", title: "the messages" }),
        cost.messages_multicast,
        cost.messages_unicast,
        cost.bytes_on_wire,
        cost.wraps,
        cost.key_encryptions,
        cost.unwraps,
        cost.modexp_total,
        cost.modexp_serial,
        cost.height,
        h("code", {}, entry.group_fp),
        h("span", {}, epochMark(app, entry.epoch),
          violations.slice(0, 3).map((v) => h("div", { class: "hint" }, `${v.check}${v.member === null ? "" : ` ${who(v.member)}`}`))),
      ].map((cell) => h("td", {}, cell)),
    );
  });
  const group = (label, span) => h("th", { colspan: span, class: "group" }, label);
  const content = table(
    ["epoch", "events", "applied", "members", "messages", "multi", "uni", "bytes", "wraps", "key enc.", "unwraps", "exp. total", "exp. serial", "height", "group key", "verifier"],
    rows,
    { class: "costs wide" },
  );
  content.querySelector("thead").prepend(
    h("tr", {}, group("", 4), group("messages", 4), group("symmetric", 3), group("public key", 2), group("", 3)),
  );
  root.append(
    h("h2", {}, "Timeline"),
    h("p", { class: "hint" }, "Costs are the core's own counts for each batch. Symmetric and public-key work are different units and are never added."),
    content,
  );
}
