// The attack games of games.py, and broken-scheme mode.

import { button, field, h, select, table, who } from "../dom.js";
import { gameRuns } from "./common.js";

const GOALS = {
  collusion: "Former members pool every key they held and try to read an epoch none of them was in.",
  forged_rekey: "A current member sends another a forged rekey message during a join (on a copy of the group).",
  leaked_key: "An outsider learns the group key of one epoch and tries to read any other.",
};

function games(app) {
  const session = app.session;
  const form = (app.forms.game ??= { coalition: [], attacker: null, victim: null, epoch: 0 });
  const members = session.members.map((m) => [String(m), `u${m}`]);
  // only someone who was away for an epoch leaves the coalition anything to attack
  const absent = app.people().filter((m) => app.state.timeline.some((t) => !t.members.includes(m)));
  form.coalition = form.coalition.filter((m) => absent.includes(m));
  if (!session.members.includes(form.attacker)) form.attacker = session.members[0];
  if (!session.members.includes(form.victim)) form.victim = session.members[session.members.length - 1];
  form.epoch = Math.min(form.epoch, session.epoch);

  const play = (request) => async () => {
    app.ui.games = { name: request.name, running: true };
    app.renderView();
    const result = await app.call("/api/game", request);
    app.ui.games = result;
    app.renderView();
  };
  const card = (name, title, controls, request) =>
    h("fieldset", { class: "game-card" },
      h("legend", {}, title),
      h("p", { class: "hint" }, GOALS[name]),
      controls,
      button("Play, signing on and off", () => play({ name, ...request() })(), { class: "primary" }));

  return h(
    "div",
    { class: "columns" },
    card("collusion", "Collusion",
      h("div", {}, "Coalition: ",
        absent.length ? "" : h("em", {}, "nobody has been outside the group yet"),
        absent.map((member) =>
          h("label", { class: "inline" },
            h("input", {
              type: "checkbox", checked: form.coalition.includes(member),
              onchange: (e) => {
                form.coalition = e.target.checked ? [...form.coalition, member] : form.coalition.filter((m) => m !== member);
              },
            }),
            `u${member}${session.members.includes(member) ? "" : " (former)"}`))),
      () => ({ coalition: form.coalition })),
    card("forged_rekey", "Forged rekey",
      h("div", {},
        field("Attacker", select(members, String(form.attacker), (v) => {
          form.attacker = Number(v);
        })),
        field("Victim", select(members, String(form.victim), (v) => {
          form.victim = Number(v);
        }))),
      () => ({ attacker: form.attacker, victim: form.victim })),
    card("leaked_key", "Leaked key",
      field("Leaked group key of", select(app.state.timeline.map((t) => [t.epoch, `epoch ${t.epoch}`]), form.epoch, (v) => {
        form.epoch = Number(v);
      })),
      () => ({ epoch: form.epoch })),
  );
}

function faultResult(app) {
  const result = app.ui.faultResult;
  if (!result) return null;
  const found = app.state.verifier.violations;
  return h(
    "div",
    {},
    h("h4", {}, `Fault ${result.fault}: ${result.script.caption ?? ""}`),
    h("p", {}, "Events run: ", app.state.timeline.slice(1).map((t) => t.events.map((e) => `${e.kind} ${who(e.member)}`).join(", ")).join(" → ")),
    found.length
      ? table(["check", "epoch", "member", "detail"], found.slice(0, 50).map((v) => [v.check, `e${v.epoch}`, v.member === null ? "—" : who(v.member), v.detail]))
      : h("p", {}, app.state.verifier.running ? "The verifier is still checking…" : "The verifier found no violation."),
    h("p", {}, button("Open the verifier panel", () => app.go("verifier")), " ", button("Look at the tree", () => app.go("tree"))),
    result.leak ? gameRuns(app, result.leak) : null,
  );
}

export async function attacksPage(app, root) {
  const session = app.session;
  const scheme = app.meta.schemes.find((s) => s.name === session.setup.scheme);
  const faults = scheme.supported_faults.filter((f) => f !== "none");
  const shown = app.ui.games;
  root.append(
    h("h2", {}, "Attack games"),
    h("p", { class: "hint" }, "Played on disposable copies rebuilt from this group's seed and events; the group on screen is not touched."),
    shown?.running ? h("p", {}, "playing…") : shown?.runs ? gameRuns(app, shown) : "",
    games(app),
    h("h2", {}, "Broken-scheme mode"),
    h("p", {}, `Starts a new ${scheme.name.toUpperCase()} group with a fault, runs a short event script that exposes it and keeps that group on screen. The current group is replaced.`),
    faults.length
      ? h("div", { class: "row" }, faults.map((fault) =>
        button(`Run ${fault}`, async () => {
          const result = await app.call("/api/fault", { fault });
          if (!result) return;
          app.ui.faultResult = result;
          app.renderView();
        }, { class: "danger" })))
      : h("p", { class: "hint" }, `${scheme.name} supports no fault yet.`),
    faultResult(app) ?? "",
    h("p", { class: "hint" }, "The event scripts are in ui/data/faults.json."),
  );
}
