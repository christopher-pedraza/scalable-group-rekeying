// The side panel: setup, membership, batch window, sending, churn and session files.

import { api, button, checkbox, eventText, field, h, save, select, table } from "./dom.js";
import { costColumns } from "./views/common.js";

const open = new Map([["Setup", true], ["Membership", true], ["Send a message", true]]);

function section(title, ...children) {
  return h(
    "details",
    {
      open: open.get(title) ?? false,
      ontoggle: (e) => open.set(title, e.target.open),
    },
    h("summary", {}, title),
    h("div", { class: "section" }, children),
  );
}

const number = (value, onchange, attributes = {}) =>
  h("input", {
    type: "number",
    value,
    oninput: (e) => onchange(e.target.value === "" ? null : Number(e.target.value)),
    ...attributes,
  });

function newSeed() {
  return crypto.getRandomValues(new Uint32Array(1))[0];
}

function setupSection(app) {
  const { schemes, limits } = app.meta;
  app.forms.setup ??= { scheme: "tgdh", seed: 1, n: 8, degree: 4, group: "toy", sign: true, fault: "none" };
  const form = app.forms.setup;
  const scheme = schemes.find((entry) => entry.name === form.scheme) ?? schemes[0];
  if (!scheme.supported_faults.includes(form.fault)) form.fault = "none";
  const warnings = h("div", {});
  const warn = () => {
    const notes = [];
    if (!scheme.implemented) notes.push(`${form.scheme}: not implemented yet.`);
    if (form.scheme === "tgdh" && form.n > limits.tgdh_max) notes.push(`TGDH is limited to ${limits.tgdh_max} members.`);
    else if (form.scheme === "tgdh" && form.n > limits.tgdh_warn) notes.push(`Above ${limits.tgdh_warn} TGDH members, creating the group and each action take seconds.`);
    if (form.scheme === "tgdh" && form.group === "2048" && form.n > limits.slow_group_warn) notes.push(`The 2048-bit group is very slow above ${limits.slow_group_warn} members.`);
    if (form.group === "2048") notes.push("With the 2048-bit group the secrecy and key reuse checks run only on request.");
    else if (form.n > limits.every_event_max) notes.push(`Above ${limits.every_event_max} members the secrecy and key reuse checks run only on request.`);
    warnings.replaceChildren(...notes.map((note) => h("p", { class: "warning" }, note)));
  };
  const set = (name, redraw = false) => (value) => {
    form[name] = value;
    if (redraw) app.render();
    else warn();
  };
  warn();
  const seed = number(form.seed, set("seed"), { min: 0, step: 1 });
  return section(
    "Setup",
    field("Scheme", select(
      schemes.map((s) => [s.name, `${s.name.toUpperCase()}${s.implemented ? "" : " (not implemented yet)"}`]),
      form.scheme, set("scheme", true),
    )),
    field("Seed", h("span", { class: "row" }, seed,
      button("New random seed", () => {
        form.seed = newSeed();
        app.render();
      })), "always recorded: reproducible, not secure"),
    field("Initial members", number(form.n, set("n"), { min: 1, max: limits.max_members })),
    field("LKH degree", number(form.degree, set("degree"), { min: limits.min_degree, max: limits.max_degree })),
    field(h("span", {}, "TGDH group"), select([["toy", "toy, 65 bits (fast, not secure)"], ["2048", "2048 bits (slow)"]], form.group, set("group", true))),
    checkbox("Sign rekey messages", form.sign, set("sign", true)),
    field("Injected fault", select(
      scheme.supported_faults.map((f) => [f, f === "none" ? "none" : f]),
      form.fault, set("fault", true),
    )),
    warnings,
    button("Start group", () => app.call("/api/new", form), { class: "primary" }),
  );
}

function memberSelect(members, value, onchange, empty) {
  return select(
    members.length ? members.map((m) => [m, `u${m}`]) : [["", empty]],
    value, onchange, { disabled: !members.length },
  );
}

// the selected ids, kept in the page state between redraws
function manySelect(members, chosen, onchange) {
  const options = members.map((m) =>
    h("option", { value: m, selected: chosen.includes(m) }, `u${m}`),
  );
  return h(
    "select",
    {
      multiple: true,
      size: Math.min(Math.max(members.length, 3), 7),
      onchange: (e) => onchange([...e.target.selectedOptions].map((o) => Number(o.value))),
    },
    options,
  );
}

function previewTable(preview) {
  const columns = [["one batch", preview.batch], ["one at a time", preview.single]];
  return h(
    "div",
    { class: "preview" },
    h("p", { class: "hint" }, "Costs of these events on copies of the group; nothing was applied."),
    costColumns(columns.map(([name, result]) => [name, result.cost ?? null, result.error])),
  );
}

function membershipSection(app) {
  const session = app.session;
  const ui = app.ui;
  const forms = app.forms;
  const { members, former, next_id: next } = session;
  const path = () => (forms.queueMode ? "/api/queue" : "/api/event");
  const act = (events, grouped = false) => app.call(path(), { events, grouped });
  const leaving = members.includes(ui.leaveWho) ? ui.leaveWho : members.includes(ui.member) ? ui.member : members[members.length - 1];
  const returning = former.includes(ui.rejoinWho) ? ui.rejoinWho : former[0];
  ui.bulkLeave = ui.bulkLeave.filter((m) => members.includes(m));
  const verb = forms.queueMode ? "Queue" : "";
  const bulk = () => {
    const events = [
      ...Array.from({ length: forms.bulkCount || 0 }, () => ({ kind: "join" })),
      ...ui.bulkLeave.map((member) => ({ kind: "leave", member })),
    ];
    if (!events.length) app.toast("choose members to leave or a number of joins", "info");
    return events;
  };
  return section(
    "Membership",
    checkbox("Batch window: queue events instead of applying them", forms.queueMode, (on) => {
      forms.queueMode = on;
      app.render();
    }),
    button(`${verb} Join u${next}`.trim(), () => act([{ kind: "join" }]), { class: "primary" }),
    h("div", { class: "row" },
      memberSelect(members, leaving, (v) => {
        ui.leaveWho = Number(v);
      }, "no members"),
      button(`${verb} Leave`.trim(), () => act([{ kind: "leave", member: ui.leaveWho ?? leaving }]))),
    h("div", { class: "row" },
      memberSelect(former, returning, (v) => {
        ui.rejoinWho = Number(v);
      }, "nobody has left"),
      button(`${verb} Rejoin`.trim(), () => act([{ kind: "rejoin", member: ui.rejoinWho ?? returning }]), { disabled: !former.length })),
    h(
      "details",
      { open: open.get("Bulk") ?? false, ontoggle: (e) => open.set("Bulk", e.target.open) },
      h("summary", {}, "Bulk join and leave"),
      field("New members to join", number(forms.bulkCount, (v) => {
        forms.bulkCount = v;
      }, { min: 0, max: 200 })),
      field("Members to leave (ctrl-click for several)", manySelect(members, ui.bulkLeave, (v) => {
        ui.bulkLeave = v;
      })),
      groupedChoice(app),
      h("div", { class: "row" },
        button(`${verb || "Apply"} bulk`, async () => {
          const events = bulk();
          if (!events.length) return;
          ui.preview = null;
          if (await act(events, forms.grouped)) {
            ui.bulkLeave = [];
            forms.bulkCount = 0;
            app.render();
          }
        }),
        button("Compare costs", async () => {
          const events = bulk();
          if (!events.length) return;
          try {
            ui.preview = await api("/api/preview", { events });
          } catch (error) {
            app.toast(error.message);
          }
          app.render();
        })),
      ui.preview ? previewTable(ui.preview) : null,
    ),
  );
}

function groupedChoice(app) {
  const { scheme } = app.session.setup;
  const batches = app.session.supports_batch;
  const name = `grouped-${Math.random()}`;
  const radio = (grouped, label) =>
    h("label", { class: "check" },
      h("input", {
        type: "radio",
        name,
        checked: app.forms.grouped === grouped,
        onchange: () => {
          app.forms.grouped = grouped;
          app.render();
        },
      }),
      h("span", {}, label));
  return h(
    "div",
    {},
    radio(true, batches ? "one batch" : `one batch (${scheme} cannot batch: applied one at a time)`),
    radio(false, "one event at a time"),
  );
}

function queueSection(app) {
  const queue = app.state.queue;
  return section(
    "Batch window",
    queue.length
      ? h("div", {},
          h("p", { class: "warning" }, "Queued, not applied: whoever is queued to leave is still a member and can read."),
          table(["#", "event", "queued at step"], queue.map((e, i) => [i + 1, eventText(e), e.time])),
          groupedChoice(app),
          h("div", { class: "row" },
            button("Apply queue", () => app.call("/api/queue/apply", { grouped: app.forms.grouped }), { class: "primary" }),
            button("Clear", () => app.call("/api/queue/clear"))))
      : h("p", { class: "hint" }, "Tick “queue events” under Membership, queue some events, send a message, then apply."),
  );
}

function sendSection(app) {
  const { members } = app.session;
  const sender = members.includes(app.ui.sender) ? app.ui.sender : members[0];
  const text = h("input", {
    type: "text",
    maxlength: 500,
    placeholder: "message text",
    value: app.forms.text ?? "",
    oninput: (e) => {
      app.forms.text = e.target.value;
    },
  });
  const send = async (event) => {
    event.preventDefault();
    const value = text.value.trim() || "hello group";
    app.ui.tab = "send";
    if (await app.call("/api/message", { sender: app.ui.sender ?? sender, text: value })) {
      app.forms.text = "";
      app.render();
    }
  };
  return section(
    "Send a message",
    h("form", { onsubmit: send },
      field("Sender", memberSelect(members, sender, (v) => {
        app.ui.sender = Number(v);
      }, "no members")),
      field("Text", text, "sealed under the sender's own group key"),
      h("button", { type: "submit" }, "Send")),
  );
}

function churnSection(app) {
  if (!app.meta.churn_implemented) {
    return section("Random churn", h("p", { class: "hint" }, "not implemented yet (workload.py)"));
  }
  const form = app.forms.churn;
  const { remaining, total } = app.state.churn;
  const set = (name) => (value) => {
    form[name] = value;
  };
  return section(
    "Random churn",
    field("Events", number(form.events, set("events"), { min: 1, max: 200 })),
    field("Workload seed", number(form.seed, set("seed"), { min: 0 })),
    field("Batch interval (0: one event per batch)", number(form.interval, set("interval"), { min: 0, step: 0.5 })),
    button("Plan (restarts the group if it has events)", () => {
      app.playing = false;
      app.call("/api/churn", { events: form.events, seed: form.seed, interval: form.interval || 0 });
    }),
    h("div", { class: "row" },
      button(app.playing ? "Pause" : "Play", () => app.play(), { disabled: !remaining }),
      button("Step", () => app.call("/api/churn/step"), { disabled: !remaining || app.playing }),
      h("span", { class: "hint" }, total ? `${total - remaining} of ${total} applied` : "no plan")),
    field("Delay between steps", h("input", {
      type: "range", min: 200, max: 3000, step: 100, value: app.forms.speed,
      oninput: (e) => {
        app.forms.speed = Number(e.target.value);
      },
    }), "shorter delay: faster"),
  );
}

function fileSection(app) {
  const load = async (event) => {
    const file = event.target.files[0];
    if (!file) return;
    let data;
    try {
      data = JSON.parse(await file.text());
    } catch {
      app.toast("that file is not JSON");
      return;
    }
    app.call("/api/load", data);
  };
  return section(
    "Save and load",
    button("Save session file", async () => {
      try {
        const data = await api("/api/save");
        const name = `session-${data.setup.scheme}-seed${data.setup.seed}.json`;
        save(name, new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
      } catch (error) {
        app.toast(error.message);
      }
    }),
    field("Load a session file", h("input", { type: "file", accept: ".json,application/json", onchange: load }), "replays the same events with the same seed"),
  );
}

export function sidebar(app) {
  if (!app.meta) return h("div", {});
  if (app.state?.queue.length) open.set("Batch window", true);
  const parts = [setupSection(app)];
  if (app.session) {
    parts.push(membershipSection(app), queueSection(app), sendSection(app), churnSection(app), fileSection(app));
  } else {
    parts.push(fileSection(app));
  }
  return h("div", {}, parts);
}
