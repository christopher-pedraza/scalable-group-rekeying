// What one or two people know, side by side, and the adversary builder.

import { add, api, badge, button, h, keyName, keyShown, long, query, select, table, who } from "../dom.js";
import { treeView } from "../tree.js";
import { epochPicker, memberOptions } from "./common.js";

const ROWS = 40;

const options = (app, current) => {
  const list = [...memberOptions(app), ["eve", "eavesdropper (given nothing)"], ["all", "all-knowing view"]];
  if (current && !list.some(([v]) => v === current)) list.push([current, current]);
  return list;
};

// a long table, cut short until asked for
function cut(app, key, headers, rows) {
  const all = app.ui.open.has(key);
  const shown = all ? rows : rows.slice(0, ROWS);
  return h(
    "div",
    {},
    table(headers, shown),
    rows.length > ROWS
      ? button(all ? "Show fewer" : `Show all ${rows.length}`, () => {
        if (all) app.ui.open.delete(key);
        else app.ui.open.add(key);
        app.renderView();
      }, { class: "link" })
      : null,
  );
}

function fold(app, key, title, content, startOpen = false) {
  return h(
    "details",
    {
      open: app.ui.folds.get(key) ?? startOpen,
      ontoggle: (e) => app.ui.folds.set(key, e.target.open),
    },
    h("summary", {}, title),
    content,
  );
}

// given: the epoch whose key an eavesdropper was handed, or null
function readableStrip(app, readable, given) {
  const cell = ({ epoch, member, readable: reads }) => {
    let kind = reads ? (member ? "good" : "bad") : member ? "bad" : "";
    let mark = reads ? (member ? "✓ reads" : "✕ reads, not a member") : member ? "! member, cannot read" : "· cannot read";
    if (epoch === given && reads) [kind, mark] = ["warn", "key given"];
    return h("li", { class: `cell ${kind}`, title: `epoch ${epoch}: ${member ? "a member" : "not a member"}, ${reads ? "can" : "cannot"} read` },
      h("strong", {}, `e${epoch}`), h("span", {}, mark));
  };
  return h("ol", { class: "readable" }, readable.map(cell));
}

function step(app, s) {
  if (s.type === "unwrap") {
    return h("li", {}, `e${s.epoch}, message ${s.message}: `, keyName(s.wrapper), " = ", keyShown(s.key), " opens the wrap and gives ",
      s.payloads.map((p) => h("div", { class: "indent" }, `${keyName(p.ref)} = `, keyShown(p))));
  }
  return h(
    "li",
    {},
    h("div", {}, `secret(${keyName(s.parent)}) = bk(${keyName(s.sibling)}) ^ secret(${keyName(s.child)}) mod p`),
    h("div", { class: "indent" }, `secret(${keyName(s.child)}) = `, keyShown(s.child_key)),
    h("div", { class: "indent" }, `bk(${keyName(s.sibling)}) = `, h("code", { class: "fp" }, s.sibling_bk_fp), " ",
      app.reveal ? [long(s.sibling_bk), s.sibling_bk_number ? h("code", {}, ` = ${s.sibling_bk_number}`) : null] : "(public)"),
    h("div", { class: "indent" }, `secret(${keyName(s.parent)}) = `, keyShown(s.parent_key)),
  );
}

async function column(app, slot, root, alive) {
  const viewer = app.ui.viewers[slot];
  const letter = slot ? "B" : "A";
  const head = h(
    "div",
    { class: "toolbar" },
    h("label", { class: "row" }, `Perspective ${letter}`,
      select([...(slot ? [["", "— none —"]] : []), ...options(app, viewer)], viewer, (v) => {
        app.ui.viewers[slot] = v;
        app.renderView();
      })),
  );
  root.append(head);
  if (!viewer) return;
  const epoch = app.epoch();
  const [data, tree] = await Promise.all([
    api(`/api/perspective?${query({ viewer, epoch, reveal: app.reveal ? 1 : null })}`),
    api(`/api/snapshot?${query({ epoch })}`).catch((error) => error),
  ]).catch((error) => {
    root.append(h("p", { class: "error-box" }, error.message));
    return [null, null];
  });
  if (!data || !alive()) return;
  const member = data.kind === "member" ? Number(data.viewer) : null;
  const key = `${slot}:${data.viewer}`;

  root.append(h("h3", {}, data.title));
  if (data.readable) {
    root.append(h("h4", {}, "Which ", app.term("epoch", "epochs"), " can be read ", app.term("closure", "(closure)")), readableStrip(app, data.readable, data.kind === "epoch" ? Number(data.viewer.split(":")[1]) : null));
    if (data.kind === "pool") root.append(h("p", { class: "hint" }, "A pool counts as a member in an epoch if any one of it was."));
  }
  if (data.readable && app.state.messages.length) {
    const answer = await app.access(data.viewer);
    if (!alive()) return;
    root.append(
      h("h4", {}, "Which sent messages can be read"),
      h("ol", { class: "readable" }, answer.messages.map((row) => {
        const text = app.state.messages[row.id]?.text ?? "";
        const bad = row.readable && !row.member_at_send;
        return h("li", { class: `cell ${row.readable ? (bad ? "bad" : "good") : ""}`, title: `“${text}”` },
          h("strong", {}, `msg ${row.id + 1}`),
          h("span", {}, row.readable ? (bad ? "✕ reads, was not a member" : "✓ reads") : "· only ciphertext"));
      })),
    );
  }

  if (tree.snapshot) {
    const held = new Set(data.held);
    const copath = new Set(data.copath);
    const snapshot = {
      ...tree.snapshot,
      nodes: tree.snapshot.nodes.map((n) => ({ ...n, held: held.has(n.id), on_copath: copath.has(n.id) })),
    };
    app.ui.smallTrees.has(key) || app.ui.smallTrees.set(key, { toggled: new Map(), view: {} });
    const kept = app.ui.smallTrees.get(key);
    if (kept.view.epoch !== epoch) kept.view = { epoch };
    root.append(
      h("h4", {}, `${data.kind === "member" || data.kind === "all" ? "Node secrets held" : "Node keys reached"} at epoch ${epoch}: ${data.held.length} of ${snapshot.nodes.length}`),
      treeView(snapshot, { ...kept, member, groupKey: tree.group, budget: 16 }),
    );
  }

  const holders = data.kind === "all" || data.kind === "pool";
  const givenTitle = {
    member: "Keys learned, and when",
    pool: "Keys given: everything the pooled members ever held",
    all: "Every key anyone has held",
    epoch: "Key given",
    eve: "Keys given: none",
  }[data.kind];
  add(
    root,
    fold(app, `given${slot}`, `${givenTitle} (${data.given.length})`,
      cut(app, `${key}:given`,
        ["epoch", "key ref", "fingerprint / value", ...(holders ? ["held by"] : [])],
        data.given.map((g) => [
          `e${g.epoch}`,
          h("span", {}, keyName(g.ref), g.label ? ` (${g.label})` : ""),
          keyShown(g),
          ...(holders ? [g.holders.map(who).join(", ")] : []),
        ])), true),
    data.kind === "all"
      ? null
      : fold(app, `derived${slot}`, `Derived by the closure, beyond what was given (${data.derived.length})`,
        data.derived.length
          ? cut(app, `${key}:derived`, ["fingerprint / value", "known as"],
            data.derived.map((d) => [keyShown(d), d.refs.length ? d.refs.map(keyName).join(", ") : "no ref"]))
          : h("p", { class: "hint" }, "Nothing more can be computed.")),
    fold(app, `walk${slot}`, `Which key opens what (${data.walkthrough.length}${data.walkthrough.length === 300 ? ", cut off" : ""})`,
      h("div", {},
        data.p && app.reveal ? h("p", {}, "Toy group: p = ", h("code", {}, data.p)) : null,
        app.reveal ? null : h("p", { class: "hint" }, "Fingerprints only. Tick “reveal keys” to see the values."),
        h("ul", { class: "walk" }, data.walkthrough.map((s) => step(app, s))))),
    fold(app, `received${slot}`,
      data.kind === "member" ? `Messages received as a member (${data.received.length} of ${data.network_messages} on the network)` : `Messages seen on the network (${data.received.length})`,
      cut(app, `${key}:received`, ["message", "epoch", "from → to", "contents"],
        data.received.map((m) => [
          button(`${m.index}`, () => {
            const first = app.state.timeline[m.epoch].first_message;
            app.ui.inspectorViewer = data.viewer.includes(":") ? "" : data.viewer;
            app.ui.tab = "inspector";
            app.selectEpoch(m.epoch);
            app.ui.message = m.index - first;
            app.renderView();
          }, { class: "link", title: "open in the message inspector" }),
          `e${m.epoch}`,
          h("span", {}, `${who(m.sender)} → ${m.recipient === null ? "group" : who(m.recipient)}`, m.own ? badge("sent it", "") : null),
          m.wraps ? `${m.wraps} wrap(s)` : `${m.blinded} blinded key(s)`,
        ]))),
  );
}

function adversary(app) {
  const form = (app.forms.adversary ??= { kind: "eve", epoch: 0, pool: [] });
  const former = app.session.former;
  form.pool = form.pool.filter((m) => former.includes(m));
  const use = (slot) => () => {
    let spec = "eve";
    if (form.kind === "epoch") spec = `epoch:${Math.min(form.epoch, app.session.epoch)}`;
    if (form.kind === "pool") {
      if (!form.pool.length) {
        app.toast("choose former members to pool", "info");
        return;
      }
      spec = `pool:${form.pool.join(",")}`;
    }
    app.ui.viewers[slot] = spec;
    app.renderView();
  };
  const radio = (kind, label, ...controls) =>
    h("div", { class: "row" },
      h("label", { class: "check" },
        h("input", {
          type: "radio", name: "adversary", value: kind, checked: form.kind === kind,
          onchange: () => {
            form.kind = kind;
          },
        }),
        h("span", {}, label)),
      controls);
  return h(
    "fieldset",
    { class: "adversary" },
    h("legend", {}, "Adversary builder: an ", app.term("eavesdropper"), " who starts with…"),
    radio("eve", "nothing"),
    radio("epoch", "the group key of ",
      select(app.state.timeline.map((t) => [t.epoch, `epoch ${t.epoch}`]), Math.min(form.epoch, app.session.epoch), (v) => {
        form.epoch = Number(v);
        form.kind = "epoch";
        app.renderView();
      })),
    radio("pool", "the pooled keys of former members: ",
      former.length
        ? former.map((m) =>
          h("label", { class: "inline" },
            h("input", {
              type: "checkbox", checked: form.pool.includes(m),
              onchange: (e) => {
                form.pool = e.target.checked ? [...form.pool, m].sort((a, b) => a - b) : form.pool.filter((x) => x !== m);
                form.kind = "pool";
                app.renderView();
              },
            }),
            `u${m}`))
        : h("em", {}, "nobody has left yet")),
    h("div", { class: "row" }, button("Show as A", use(0), { class: "primary" }), button("Show as B", use(1))),
  );
}

export async function perspectivesPage(app, root, alive) {
  const a = h("div", { class: "perspective" });
  const b = h("div", { class: "perspective" });
  root.append(
    h("div", { class: "toolbar" }, epochPicker(app), h("span", { class: "hint" }, "Keys and readable epochs are as of the latest epoch; the tree shows the chosen one.")),
    adversary(app),
    h("div", { class: app.ui.viewers[1] ? "columns two" : "columns" }, a, b),
  );
  // one after the other, as each closure is computed on the server one at a time
  // and awaited, so that the page keeps its scroll position when redrawn
  await column(app, 0, a, alive);
  if (alive()) await column(app, 1, b, alive);
}
