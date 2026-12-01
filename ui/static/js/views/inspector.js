// The rekey messages of one epoch, stepped through one at a time on the tree.

import { api, badge, button, h, keyName, keyShown, long, query, select, table, who, wrapName } from "../dom.js";
import { leafOf } from "../layout.js";
import { treeView } from "../tree.js";
import { epochPicker, memberOptions, sender } from "./common.js";

const ROWS = 100;

// the node a KeyRef names, if this tree has it
const nodeOf = (snapshot, ref) => snapshot.nodes.find((n) => n.id === ref.node);

function arrowsFor(snapshot, message) {
  const arrows = [];
  const marks = new Map();
  const mark = (id, name) => marks.set(id, [...(marks.get(id) ?? []), name]);
  const from = message.sender === null ? null : leafOf(snapshot, message.sender);
  if (from) mark(from.id, "sender");
  const to = message.recipient === null ? null : leafOf(snapshot, message.recipient);
  if (to) mark(to.id, "recipient");
  for (const wrap of message.wraps) {
    for (const payload of wrap.payloads) {
      arrows.push({
        from: wrap.wrapper.node,
        to: payload.node,
        label: `{${keyName(payload)}} under ${keyName(wrap.wrapper)}`,
      });
      if (nodeOf(snapshot, payload)) mark(payload.node, "published");
    }
  }
  for (const entry of message.blinded) {
    if (!nodeOf(snapshot, entry.node)) continue;
    mark(entry.node.node, "published");
    if (from && from.id !== entry.node.node) {
      arrows.push({ from: from.id, to: entry.node.node, label: `${who(message.sender)} publishes ${keyName(entry.node)}` });
    }
  }
  return { arrows, marks, focus: [from?.id, to?.id].filter((id) => id !== undefined) };
}

function opened(wrap) {
  if (wrap.opened === undefined) return null;
  if (wrap.opened === null) return badge("cannot open", "");
  return h(
    "div",
    {},
    badge("✓ opens it", "good"),
    h("div", {}, "with ", keyShown(wrap.opened.key)),
    wrap.opened.payloads.map((p) => h("div", {}, `${keyName(p.ref)} = `, keyShown(p))),
  );
}

function detail(app, message, withViewer, showAll) {
  const parts = [
    h("h3", {}, `Message ${message.index}: ${sender(message)}`),
    h(
      "p",
      {},
      `${message.size.toLocaleString("en-US")} bytes · `,
      message.signed
        ? [badge(message.signature_valid ? "✓ signature verifies" : "✕ signature does not verify", message.signature_valid ? "good" : "bad"), " ", long(message.signature, 32)]
        : badge("unsigned", "warn"),
    ),
  ];
  const limit = showAll ? Infinity : ROWS;
  if (message.wraps.length) {
    parts.push(
      h("h4", {}, "Wraps, written {payload}", h("sub", {}, "wrapper"), " ", app.term("wrap", "(?)")),
      table(
        ["wrap", "ciphertext", ...(withViewer ? ["this perspective"] : [])],
        message.wraps.slice(0, limit).map((w) => [
          wrapName(w),
          h("span", {}, `${w.blob_len} bytes `, long(w.blob)),
          ...(withViewer ? [opened(w)] : []),
        ]),
      ),
    );
  }
  if (message.blinded.length) {
    parts.push(
      h("h4", {}, "Published nodes and ", app.term("blinded key", "blinded keys")),
      table(
        ["node", "leaf of / children", "blinded key (public)", ...(withViewer ? ["secret held by this perspective"] : [])],
        message.blinded.slice(0, limit).map((b) => [
          keyName(b.node),
          b.member !== null ? who(b.member) : b.children.map(keyName).join(", "),
          b.bk
            ? h("span", {}, h("code", { class: "fp" }, b.bk_fp), " ", long(b.bk), app.reveal && b.bk_number ? h("code", {}, ` = ${b.bk_number}`) : null)
            : h("em", {}, "empty on purpose: nobody needs the root's blinded key"),
          ...(withViewer ? [b.secret ? keyShown(b.secret) : "—"] : []),
        ]),
      ),
    );
  }
  const total = Math.max(message.wraps.length, message.blinded.length);
  if (total > limit) {
    parts.push(h("p", { class: "hint" }, `Showing ${ROWS} of ${total} entries. `, button("Show all", () => {
      app.ui.allEntries = true;
      app.renderView();
    })));
  }
  return h("div", { class: "message-detail" }, parts);
}

export async function inspectorPage(app, root) {
  const epoch = app.epoch();
  const viewer = app.ui.inspectorViewer;
  const parameters = { epoch, viewer, reveal: viewer && app.reveal ? 1 : null };
  const data = await api(`/api/messages?${query(parameters)}`);
  const memberViewer = /^\d+$/.test(viewer) ? viewer : null;
  const tree = await api(`/api/snapshot?${query({ epoch, viewer: memberViewer })}`).catch((error) => error);

  const count = data.messages.length;
  const index = Math.min(app.ui.message, count - 1);
  const message = data.messages[index];
  const step = (to) => {
    app.ui.message = Math.min(Math.max(to, 0), count - 1);
    app.ui.allEntries = false;
    app.renderView();
  };

  root.append(
    h(
      "div",
      { class: "toolbar" },
      epochPicker(app),
      h("label", { class: "row" }, "Seen by",
        select(
          [["", "the network only"], ...memberOptions(app), ["eve", "eavesdropper"], ["all", "all-knowing view"]],
          viewer,
          (v) => {
            app.ui.inspectorViewer = v;
            app.renderView();
          },
        )),
      viewer && !app.reveal ? h("span", { class: "hint" }, "tick “reveal keys” to see key values") : null,
    ),
  );
  root.append(
    h("p", { class: "hint" }, "Terms (hover): ",
      ["epoch", "multicast", "unicast", "wrap", "blinded key", "sponsor", "co-path"].map((name) => [app.term(name), " "])),
  );
  if (!message) {
    root.append(h("p", {}, "No rekey messages in this epoch."));
    return;
  }
  root.append(
    h(
      "div",
      { class: "toolbar" },
      button("◀ Previous message", () => step(index - 1), { disabled: index === 0 }),
      h("strong", {}, `message ${index + 1} of ${count} in epoch ${epoch}`),
      button("Next message ▶", () => step(index + 1), { disabled: index === count - 1, class: "primary" }),
    ),
  );

  const list = h(
    "ol",
    { class: "message-list" },
    data.messages.slice(Math.max(0, index - 50), index + 100).map((m) => {
      const position = m.index - data.messages[0].index;
      return h("li", {},
        button(
          `${position + 1}. ${sender(m)} · ${m.size} B · ${m.wraps.length ? `${m.wraps.length} wrap(s)` : `${m.blinded.length} node(s)`}`,
          () => step(position),
          { class: position === index ? "link current" : "link" },
        ));
    }),
  );
  let picture = h("p", { class: "hint" }, tree.message ?? "");
  if (tree.snapshot) {
    const { arrows, marks, focus } = arrowsFor(tree.snapshot, message);
    picture = treeView(tree.snapshot, {
      toggled: app.ui.toggled,
      view: app.ui.treeView.epoch === epoch ? app.ui.treeView : (app.ui.treeView = { epoch }),
      member: memberViewer === null ? null : Number(memberViewer),
      groupKey: tree.group,
      marks,
      focus,
      arrows,
    });
  }
  root.append(
    h("div", { class: "inspector" }, list, picture),
    h("p", { class: "hint" },
      message.wraps.length
        ? "Arrows: from the wrapping key to each key inside the wrap."
        : "Arrows: from the sender's leaf to each node it publishes in this message."),
    detail(app, message, Boolean(viewer), app.ui.allEntries),
  );
}
