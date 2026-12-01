// Who can read what: people by epochs and by UI messages.

import { button, h, table } from "../dom.js";
import { automatic, epochLink, oneByOne } from "./common.js";

// member and readable -> the cell
function cell(member, readable, what) {
  const [mark, kind, text] = readable
    ? member ? ["✓", "good", "member, reads"] : ["✕", "bad", "NOT a member, reads"]
    : member ? ["!", "bad", "member, cannot read"] : ["·", "", "not a member, cannot read"];
  return h("td", { class: `cell ${kind} ${member ? "member" : ""}`, title: `${what}: ${text}` }, mark);
}

export async function accessPage(app, root, alive) {
  const epochs = app.state.timeline.map((t) => t.epoch);
  const messages = app.state.messages;
  const everyone = ["eve", ...app.people().map(String)];
  const rows = new Map();
  const body = everyone.map((viewer) => {
    const name = viewer === "eve" ? "eavesdropper" : `u${viewer}`;
    const pending = h("td", { colspan: epochs.length + messages.length, class: "hint" }, "not computed");
    const row = h("tr", {},
      h("th", {}, button(name, () => app.go("perspectives", { viewers: [viewer, ""] }), { class: "link", title: "open this perspective" })),
      pending);
    rows.set(viewer, row);
    return row;
  });
  const content = table(["person", ...epochs.map((e) => `e${e}`), ...messages.map((m) => `msg ${m.id + 1}`)], body, { class: "matrix" });
  const headers = content.querySelectorAll("thead th");
  epochs.forEach((e, i) => headers[i + 1].replaceChildren(epochLink(app, e)));
  messages.forEach((m, i) => {
    headers[epochs.length + i + 1].title = `“${m.text}” from u${m.sender} in epoch ${m.epoch}`;
  });

  const status = h("p", { class: "hint" });
  let asked = 0;
  let done = 0;
  let queue = Promise.resolve();
  const compute = (viewers) => {
    asked += viewers.length;
    queue = queue.then(() => oneByOne(app, viewers, alive, (viewer, answer, error) => {
      done += 1;
      const row = rows.get(viewer);
      while (row.children.length > 1) row.lastChild.remove();
      if (error) {
        row.append(h("td", { colspan: epochs.length + messages.length, class: "warning" }, error.message));
      } else {
        for (const r of answer.readable) row.append(cell(r.member, r.readable, `epoch ${r.epoch}`));
        for (const m of answer.messages) row.append(cell(m.member_at_send, m.readable, `message ${m.id + 1}`));
      }
      status.textContent = done < asked ? `computing… ${done} of ${asked}` : `computed ${done} perspective(s)`;
    }));
  };
  const first = everyone.slice(0, automatic(app));
  const rest = everyone.slice(first.length);
  const more = rest.length
    ? button(`Compute the other ${rest.length} people`, () => {
      more.remove();
      compute(rest);
    })
    : null;

  root.append(
    h("h2", {}, "Who can read what"),
    h("div", { class: "legend" },
      h("span", { class: "legend-item" }, h("i", { class: "swatch member" }), "shaded: a member in that epoch"),
      h("span", { class: "legend-item" }, "✓ member who reads"),
      h("span", { class: "legend-item" }, "✕ reads although not a member"),
      h("span", { class: "legend-item" }, "! member who cannot read"),
      h("span", { class: "legend-item" }, "· cannot read, not a member")),
    h("p", { class: "hint" }, "An epoch is readable if the closure of every key the person ever held opens that epoch's ", app.term("probe"), "."),
    status,
    more ?? "",
    content,
  );
  compute(first);
}
