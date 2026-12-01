// The verifier's judgement.

import { button, h, table, who } from "../dom.js";
import { epochLink } from "./common.js";

const STATUS = {
  pass: ["✓", "PASS", "good"],
  fail: ["✕", "FAIL", "bad"],
  incomplete: ["?", "NOT FULLY CHECKED", "warn"],
  error: ["!", "CHECK ERROR", "bad"],
};

export function verifierPill(app) {
  const verifier = app.state.verifier;
  const [mark, label, kind] = STATUS[verifier.status];
  const count = verifier.violations.length;
  return button(
    `${mark} Verifier: ${label}${count ? ` (${count})` : ""}${verifier.running ? " · checking…" : ""}`,
    () => app.go("verifier"),
    { class: `pill ${kind}`, title: "open the verifier panel" },
  );
}

function coverage(app) {
  const { checked_through: through, every_event: every } = app.state.verifier;
  const last = app.session.epoch;
  const state = "Membership and agreement were checked after every event. ";
  if (through >= last) return `${state}Secrecy, reachability and key reuse cover all epochs up to ${last}.`;
  const history = through < 0
    ? "Secrecy, reachability and key reuse have NOT been checked."
    : `Secrecy, reachability and key reuse have NOT been checked since epoch ${through} (now ${last}).`;
  return `${state}${history}${every ? "" : " In this group they run only on request."}`;
}

export async function verifierPage(app, root) {
  const verifier = app.state.verifier;
  const [mark, label, kind] = STATUS[verifier.status];
  const found = verifier.violations;
  root.append(
    h("h2", {}, "Verifier"),
    h("div", { class: `indicator ${kind}`, role: "status" }, h("span", { class: "mark" }, mark), h("strong", {}, label),
      h("span", {}, found.length ? `${found.length} violation(s)` : "no violations found by the checks that ran")),
    h("p", {}, coverage(app)),
    verifier.error ? h("p", { class: "error-box" }, verifier.error) : "",
    h("p", {},
      button(verifier.running ? "Checking…" : "Run the full check now", () => app.call("/api/verifier/run"), { disabled: verifier.running }),
      h("span", { class: "hint" }, " runs on a copy of the history, without blocking the page" +
        (app.session.setup.group === "2048" ? "; with the 2048-bit group it can take a minute or more" : ""))),
    found.length
      ? table(
        ["check", "epoch", "member", "detail"],
        found.map((v) => [
          v.check,
          epochLink(app, v.epoch),
          v.member === null ? "—" : button(who(v.member), () => app.go("perspectives", { viewers: [String(v.member), ""] }), { class: "link" }),
          v.detail,
        ]),
      )
      : "",
    h("h3", {}, "What the check assumes"),
    h("ul", {}, app.meta.glossary.assumptions.map((text) => h("li", {}, text))),
  );
}
