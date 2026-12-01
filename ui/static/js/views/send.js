// UI messages: who reads each one, and who sees only ciphertext.

import { badge, button, h, keyName, long } from "../dom.js";
import { automatic, epochLink, oneByOne } from "./common.js";

function verdict(name, row) {
  if (row.readable && !row.member_at_send) {
    const later = !row.readable_at_send;
    return h("li", { class: "chip-reader bad", title: "was not a member when this was sent" },
      h("strong", {}, name), later ? " ✕ gained access" : " ✕ reads, was not a member");
  }
  if (row.readable) {
    const gained = !row.readable_at_send;
    return h("li", { class: `chip-reader ${gained || row.queued_leaver ? "warn" : "good"}` },
      h("strong", {}, name), gained ? " ! gained access" : " ✓ reads",
      row.queued_leaver ? " (was queued to leave)" : "");
  }
  return h("li", { class: `chip-reader ${row.member_at_send ? "bad" : ""}` },
    h("strong", {}, name), row.member_at_send ? " ! member, only ciphertext" : " · only ciphertext");
}

export async function sendPage(app, root, alive) {
  const messages = app.state.messages;
  root.append(
    h("h2", {}, "Sent messages"),
    h("p", { class: "hint" },
      "Send from the side panel. Each message is sealed under the sender's own group key and kept apart from the transcript the verifier checks. Who can read is computed with the verifier's ",
      app.term("closure"), " from every key a person ever held, and recomputed after each event."),
  );
  if (!messages.length) {
    root.append(h("p", {}, "Nothing sent yet."));
    return;
  }
  const lists = new Map();
  const status = new Map();
  for (const message of [...messages].reverse()) {
    const readers = h("ul", { class: "readers" });
    const note = h("p", { class: "hint" });
    lists.set(message.id, readers);
    status.set(message.id, note);
    root.append(
      h("article", { class: "message" },
        h("h3", {}, `“${message.text}”`),
        h("p", {}, `from u${message.sender} in `, epochLink(app, message.epoch), `, sealed under ${keyName(message.ref)}`,
          message.queued_leavers.length
            ? [" ", badge(`sent while ${message.queued_leavers.map((m) => `u${m}`).join(", ")} was queued to leave`, "warn")]
            : null),
        h("p", {}, "ciphertext, as everyone sees it: ", long(message.blob, 48)),
        note,
        readers),
    );
  }
  const everyone = ["eve", ...app.people().map(String)];
  let asked = 0;
  let done = 0;
  let queue = Promise.resolve();
  const compute = (viewers) => {
    asked += viewers.length;
    queue = queue.then(() => oneByOne(app, viewers, alive, (viewer, answer, error) => {
      done += 1;
      for (const message of messages) {
        const name = viewer === "eve" ? "eavesdropper" : `u${viewer}`;
        const row = answer?.messages.find((r) => r.id === message.id);
        if (row) lists.get(message.id).append(verdict(name, row));
        else if (error) lists.get(message.id).append(h("li", { class: "chip-reader bad" }, `${name}: ${error.message}`));
        status.get(message.id).textContent = done < asked ? `computing… ${done} of ${asked}` : "";
      }
    }));
  };
  const first = everyone.slice(0, automatic(app));
  const rest = everyone.slice(first.length);
  if (rest.length) {
    const more = button(`Compute the other ${rest.length} people`, () => {
      more.remove();
      compute(rest);
    });
    root.insertBefore(h("p", {}, `Access is computed for the first ${first.length}; the rest on request. `, more), root.children[2]);
  }
  compute(first);
}
