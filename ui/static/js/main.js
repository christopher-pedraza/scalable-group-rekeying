// The page: its state, the frame around the tabs, and the keyboard shortcuts.

import { api, badge, button, checkbox, h } from "./dom.js";
import { sidebar } from "./sidebar.js";
import { accessPage } from "./views/access.js";
import { attacksPage } from "./views/attacks.js";
import { gameRuns } from "./views/common.js";
import { comparePage } from "./views/compare.js";
import { experimentsPage } from "./views/experiments.js";
import { inspectorPage } from "./views/inspector.js";
import { perspectivesPage } from "./views/perspectives.js";
import { scenariosPage } from "./views/scenarios.js";
import { sendPage } from "./views/send.js";
import { timelinePage, timelineStrip } from "./views/timeline.js";
import { treePage } from "./views/tree.js";
import { verifierPage, verifierPill } from "./views/verifier.js";

export const TABS = [
  ["tree", "Tree", treePage],
  ["timeline", "Timeline", timelinePage],
  ["inspector", "Rekey messages", inspectorPage],
  ["perspectives", "Perspectives", perspectivesPage],
  ["send", "Sent messages", sendPage],
  ["access", "Access matrix", accessPage],
  ["verifier", "Verifier", verifierPage],
  ["attacks", "Attacks & faults", attacksPage],
  ["compare", "Compare", comparePage],
  ["experiments", "Experiments", experimentsPage],
  ["scenarios", "Scenarios", scenariosPage],
];

// what belongs to one session and is dropped when a new one starts
const sessionUi = () => ({
  epoch: null, // null follows the latest
  member: null,
  message: 0,
  inspectorViewer: "",
  viewers: ["1", ""],
  toggled: new Map(),
  treeView: {},
  smallTrees: new Map(),
  preview: null,
  games: null,
  faultResult: null,
  leaveWho: null,
  rejoinWho: null,
  bulkLeave: [],
  sender: null,
  compareTrees: new Map(),
  open: new Set(), // long tables shown in full
  folds: new Map(), // which sections are open
  allEntries: false,
});

const stored = (name, fallback) => {
  try {
    return JSON.parse(localStorage.getItem(name)) ?? fallback;
  } catch {
    return fallback;
  }
};

const app = {
  meta: null,
  state: null,
  ui: { tab: "tree", scenario: null, ...sessionUi() },
  reveal: false, // never remembered: it is switched on for one demonstration
  presentation: stored("presentation", false),
  theme: stored("theme", null),
  hideSide: false,
  forms: { setup: null, bulkCount: 4, grouped: true, queueMode: false, churn: { events: 20, seed: 1, interval: 0 }, speed: 1200 },
  playing: false,
  busy: 0,
  generation: 0,
  cache: new Map(), // access answers, per session and epoch
  poller: null,

  get session() {
    return this.state?.session ?? null;
  },

  // the epoch on screen
  epoch() {
    return this.ui.epoch ?? this.session?.epoch ?? 0;
  },

  term(name, label = name) {
    const text = this.meta?.glossary.terms[name];
    return h("abbr", { class: "term", title: text, tabindex: 0 }, label);
  },

  toast(message, kind = "error") {
    const note = h("div", { class: `toast ${kind}` }, message);
    document.getElementById("toasts").append(note);
    setTimeout(() => note.remove(), kind === "error" ? 8000 : 4000);
  },

  // adopts a state the server sent
  adopt(state) {
    const before = this.session?.id;
    const last = this.session?.epoch;
    this.state = state;
    if (this.session?.id !== before) {
      Object.assign(this.ui, sessionUi(), { scenario: null });
      this.ui.viewers = [String(this.session?.members[0] ?? "eve"), ""];
      this.forms.setup = this.session ? { ...this.session.setup } : this.forms.setup;
      this.cache.clear();
      this.playing = false;
    } else if (this.session?.epoch > last) {
      // something was applied: show it
      Object.assign(this.ui, { epoch: null, message: 0, preview: null, faultResult: null });
    }
    this.poll();
  },

  // a request that changes something: shows errors, adopts the new state, redraws
  async call(path, body = {}) {
    this.busy += 1;
    document.body.classList.add("busy");
    try {
      const result = await api(path, body);
      if (result.session !== undefined && result.timeline) this.adopt(result);
      return result;
    } catch (error) {
      if (error.state) this.adopt(error.state);
      this.toast(error.message);
      return null;
    } finally {
      this.busy -= 1;
      if (!this.busy) document.body.classList.remove("busy");
      this.render();
    }
  },

  // who may be asked about: everyone who has been a member
  people() {
    const { members, former } = this.session;
    return [...members, ...former].sort((a, b) => a - b);
  },

  // readable epochs and messages of one perspective, computed once per epoch
  access(viewer) {
    const { id, epoch } = this.session;
    const key = `${id}:${epoch}:${this.state.messages.length}:${viewer}`;
    if (!this.cache.has(key)) {
      const asked = api(`/api/access?viewer=${encodeURIComponent(viewer)}`);
      asked.catch(() => this.cache.delete(key));
      this.cache.set(key, asked);
    }
    return this.cache.get(key);
  },

  go(tab, changes = {}) {
    if (tab !== this.ui.tab) document.getElementById("view").scrollTop = 0;
    Object.assign(this.ui, changes, { tab });
    this.render();
  },

  selectEpoch(epoch) {
    const last = this.session.epoch;
    const chosen = Math.min(Math.max(epoch, 0), last);
    this.ui.epoch = chosen === last ? null : chosen;
    this.ui.message = 0;
    this.ui.treeView = {};
    this.render();
  },

  async scenarioStep(id, step) {
    const result = await this.call("/api/scenario", { id, step });
    if (!result) return;
    this.ui.scenario = result.scenario;
    const view = result.scenario.view;
    this.ui.tab = view.tab ?? this.ui.tab;
    if (view.epoch !== undefined) this.ui.epoch = view.epoch === this.session.epoch ? null : view.epoch;
    if (view.member !== undefined) this.ui.member = view.member;
    if (view.viewer !== undefined) this.ui.viewers = [view.viewer, view.viewer2 ?? ""];
    if (view.reveal !== undefined) this.reveal = view.reveal === true;
    if (result.scenario.games.length) this.ui.games = result.scenario.games[0];
    this.render();
  },

  async reset() {
    this.playing = false;
    if (this.ui.scenario) await this.scenarioStep(this.ui.scenario.id, 0);
    else if (this.session) await this.call("/api/reset");
    else await this.call("/api/new", this.forms.setup ?? {});
  },

  async play() {
    this.playing = !this.playing;
    this.render();
    const step = async () => {
      if (!this.playing) return;
      if (!this.state.churn.remaining) {
        this.playing = false;
        this.render();
        return;
      }
      if (!(await this.call("/api/churn/step"))) this.playing = false;
      else setTimeout(step, this.forms.speed);
    };
    await step();
  },

  // while a check runs in the background, ask for its result
  poll() {
    if (!this.state?.verifier?.running || this.poller) return;
    this.poller = setTimeout(async () => {
      this.poller = null;
      const before = this.session?.id;
      try {
        this.adopt(await api("/api/state")); // which asks again if still running
      } catch (error) {
        this.toast(error.message);
        return;
      }
      if (this.session?.id !== before) {
        this.render();
        return;
      }
      renderTop();
      renderTimeline();
      if (!this.state.verifier?.running || this.ui.tab === "verifier") this.renderView();
    }, 800);
  },

  setPresentation(on) {
    this.presentation = on;
    localStorage.setItem("presentation", JSON.stringify(on));
    this.render();
  },

  toggleTheme() {
    const dark = this.theme
      ? this.theme === "dark"
      : matchMedia("(prefers-color-scheme: dark)").matches;
    this.theme = dark ? "light" : "dark";
    localStorage.setItem("theme", JSON.stringify(this.theme));
    this.render();
  },

  render() {
    document.documentElement.classList.toggle("presentation", this.presentation);
    document.body.classList.toggle("presentation", this.presentation);
    document.body.classList.toggle("no-side", this.hideSide);
    document.body.classList.toggle("revealing", this.reveal);
    if (this.theme) document.documentElement.setAttribute("data-theme", this.theme);
    renderTop();
    renderBanners();
    document.getElementById("side").replaceChildren(sidebar(this));
    renderTabs();
    renderTimeline();
    this.renderView();
  },

  async renderView() {
    const generation = ++this.generation;
    const alive = () => generation === this.generation;
    const host = document.getElementById("view");
    const root = h("div", { class: "page" });
    const entry = TABS.find(([name]) => name === this.ui.tab) ?? TABS[0];
    host.classList.add("loading");
    try {
      if (!this.session && !["experiments", "scenarios"].includes(entry[0])) {
        root.append(h("p", {}, "No group yet: choose a setup on the left and start one."));
      } else {
        await entry[2](this, root, alive);
      }
    } catch (error) {
      root.append(h("p", { class: "error-box" }, error.message));
      if (!error.status) console.error(error);
    }
    if (!alive()) return;
    host.classList.remove("loading");
    host.replaceChildren(root);
  },
};

function renderTop() {
  const session = app.session;
  let summary = null;
  if (session) {
    const setup = session.setup;
    summary = h(
      "span",
      { class: "summary" },
      `${setup.scheme.toUpperCase()} · ${session.members.length} members · seed ${setup.seed} · `,
      setup.scheme === "tgdh" ? `${setup.group === "toy" ? "toy" : "2048-bit"} group · ` : null,
      setup.scheme === "lkh" ? `degree ${setup.degree} · ` : null,
      setup.sign ? "signed" : "unsigned",
      setup.fault === "none" ? null : badge(`fault: ${setup.fault}`, "bad"),
    );
  }
  document.getElementById("top").replaceChildren(
    h("h1", {}, "Group rekeying"),
    summary ?? "",
    session ? badge("reproducible, not secure", "warn", "every run is seeded: keys can be reproduced from the seed") : "",
    session ? verifierPill(app) : "",
    h("span", { class: "spacer" }),
    checkbox("Reveal keys (for demonstration only)", app.reveal, (on) => {
      app.reveal = on;
      app.render();
    }, { id: "reveal" }),
    button("Present", () => app.setPresentation(!app.presentation), { "aria-pressed": String(app.presentation), title: "large text, high contrast (p)" }),
    button("Theme", () => app.toggleTheme(), { title: "light or dark (t)" }),
    button("Reset", () => app.reset(), { title: "same setup and seed again (r)" }),
    button("?", showHelp, { title: "keyboard shortcuts (?)" }),
  );
}

function renderBanners() {
  const banners = [];
  const session = app.session;
  if (app.reveal) {
    banners.push(h("div", { class: "banner reveal" }, "Key values are revealed for the selected perspective. For demonstration only."));
  }
  if (session?.broken) {
    banners.push(
      h("div", { class: "banner bad" }, `This session is broken: ${session.broken}. `, button("Reset", () => app.reset())),
    );
  }
  for (const warning of session?.warnings ?? []) {
    banners.push(h("div", { class: "banner warn" }, warning));
  }
  const scenario = app.ui.scenario;
  if (scenario) {
    const { id, step, steps, title, caption, games } = scenario;
    banners.push(
      h(
        "div",
        { class: "banner scenario" },
        h("div", { class: "scenario-line" },
          button("◀ Previous", () => app.scenarioStep(id, step - 1), { disabled: step === 0 }),
          button("Next ▶", () => app.scenarioStep(id, step + 1), { disabled: step === steps - 1, class: "primary" }),
          h("span", { class: "hint" }, `${title} · step ${step + 1} of ${steps}`),
          h("strong", { class: "caption" }, caption),
          button("Exit", () => {
            app.ui.scenario = null;
            app.render();
          }),
        ),
        app.ui.tab === "attacks" ? null : games.map((game) => gameRuns(app, game)),
      ),
    );
  }
  document.getElementById("banners").replaceChildren(...banners);
}

function renderTabs() {
  document.getElementById("tabs").replaceChildren(
    ...TABS.map(([name, label], i) =>
      button(label, () => app.go(name), {
        class: name === app.ui.tab ? "tab current" : "tab",
        "aria-current": name === app.ui.tab ? "page" : null,
        title: i < 10 ? `key ${(i + 1) % 10}` : null,
      }),
    ),
  );
}

function renderTimeline() {
  document.getElementById("timeline").replaceChildren(
    ...(app.session ? [timelineStrip(app)] : []),
  );
  document.querySelector("#timeline .current")?.scrollIntoView({ block: "nearest", inline: "nearest" });
}

const SHORTCUTS = [
  ["← →", "previous / next scenario step, or epoch"],
  ["1 – 9, 0", "switch tabs"],
  ["j", "join a new member"],
  ["l", "the highlighted member leaves"],
  ["r", "reset: same setup and seed (in a scenario: first step)"],
  ["space", "play or pause random churn"],
  ["f", "fit the tree"],
  ["k", "reveal keys on or off"],
  ["p", "presentation mode"],
  ["t", "light or dark"],
  ["s", "show or hide the side panel"],
  ["?", "this help"],
];

function showHelp() {
  const dialog = document.getElementById("help");
  dialog.replaceChildren(
    h("h2", {}, "Keyboard shortcuts"),
    h("dl", {}, SHORTCUTS.map(([key, text]) => [h("dt", {}, h("kbd", {}, key)), h("dd", {}, text)])),
    button("Close", () => dialog.close()),
    h("h2", {}, "Terms"),
    h("dl", {}, Object.entries(app.meta?.glossary.terms ?? {}).map(([term, text]) => [h("dt", {}, h("strong", {}, term)), h("dd", {}, text)])),
  );
  dialog.showModal();
}

function onKey(event) {
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  const tag = event.target.tagName;
  if (["INPUT", "TEXTAREA", "SELECT"].includes(tag)) return;
  if (document.getElementById("help").open) return;
  if (event.key === " " && tag === "BUTTON") return;
  const session = app.session;
  const scenario = app.ui.scenario;
  const idle = !app.busy;
  const move = (by) => {
    if (scenario) {
      const step = scenario.step + by;
      if (idle && step >= 0 && step < scenario.steps) app.scenarioStep(scenario.id, step);
    } else if (session) app.selectEpoch(app.epoch() + by);
  };
  const actions = {
    ArrowLeft: () => move(-1),
    ArrowRight: () => move(1),
    j: () => session && idle && app.call(app.forms.queueMode ? "/api/queue" : "/api/event", { events: [{ kind: "join" }] }),
    l: () => {
      if (!session || !idle) return;
      if (app.ui.member === null) app.toast("highlight a member first (click a leaf)", "info");
      else app.call(app.forms.queueMode ? "/api/queue" : "/api/event", { events: [{ kind: "leave", member: app.ui.member }] });
    },
    r: () => idle && !event.repeat && app.reset(),
    " ": () => session && app.state.churn.total && app.play(),
    f: () => document.querySelector("#view .tree-tools .fit")?.click(),
    k: () => {
      app.reveal = !app.reveal;
      app.render();
    },
    p: () => app.setPresentation(!app.presentation),
    t: () => app.toggleTheme(),
    s: () => {
      app.hideSide = !app.hideSide;
      app.render();
    },
    "?": showHelp,
  };
  if (/^[0-9]$/.test(event.key)) {
    const tab = TABS[(Number(event.key) + 9) % 10];
    app.go(tab[0]);
  } else if (actions[event.key]) {
    actions[event.key]();
  } else return;
  event.preventDefault();
}

async function start() {
  document.addEventListener("keydown", onKey);
  try {
    app.meta = await api("/api/meta");
    const state = await api("/api/state");
    app.adopt(state);
    if (!state.session) await app.call("/api/new", {});
  } catch (error) {
    document.getElementById("view").replaceChildren(h("p", { class: "error-box" }, error.message));
    return;
  }
  app.render();
}

start();
