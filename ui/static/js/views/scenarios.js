// The list of guided scenarios; the banner at the top steps through the chosen one.

import { api, button, h, table } from "../dom.js";

export async function scenariosPage(app, root) {
  const { scenarios } = await api("/api/scenarios");
  root.append(
    h("h2", {}, "Guided scenarios"),
    h("p", {}, "Starting one replaces the group on screen. Step with the buttons at the top or the ← → keys; Reset returns to the first step."),
    table(
      ["scenario", "steps", ""],
      scenarios.map((s) => [
        s.title,
        s.steps,
        s.error
          ? h("span", { class: "warning" }, `broken file: ${s.error}`)
          : button("Start", () => app.scenarioStep(s.id, 0), { class: "primary" }),
      ]),
    ),
    h("p", { class: "hint" }, "Each scenario is a file in ui/data/scenarios/. Edit them freely: they are read again on every step."),
  );
}
