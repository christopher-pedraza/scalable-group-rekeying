// Runs the experiments and shows what they print and the files they write.

import { api, badge, button, h, table, who } from "../dom.js";

const plain = (value) => (typeof value === "object" && value !== null ? JSON.stringify(value) : String(value));

// any list of rows, column by column
function generic(rows) {
  const columns = [...new Set(rows.flatMap((row) => Object.keys(row)))];
  return table(columns, rows.slice(0, 500).map((row) => columns.map((c) => plain(row[c] ?? "—"))), { class: "costs wide" });
}

const won = (result) => badge(result.adversary_won ? "✕ won" : "✓ lost", result.adversary_won ? "bad" : "good");
const epochs = (list) => (list.length ? list.map((e) => `e${e}`).join(" ") : "none");
const groups = (rows, key) => {
  const found = new Map();
  for (const row of rows) found.set(key(row), [...(found.get(key(row)) ?? []), row]);
  return [...found];
};

function exp4(rows) {
  const checks = ["membership", "agreement", "key_reuse", "secrecy", "reachability"];
  return h("div", {},
    table(["scheme", "fault", ...checks.map((c) => c.replace("_", " ")), "as expected (saved by the experiment)", "violations"],
      rows.map((r) => [
        r.scheme, r.fault, ...checks.map((c) => r[c]),
        badge(r.as_expected ? "✓ as expected" : "✕ UNEXPECTED", r.as_expected ? "good" : "bad"),
        h("details", {}, h("summary", {}, `${r.violations.length}`),
          h("ul", {}, r.violations.map((v) => h("li", {}, `e${v.epoch} ${v.check}${v.member === null ? "" : ` ${who(v.member)}`}: ${v.detail}`)))),
      ]), { class: "costs" }));
}

function exp5(rows) {
  return table(["scheme", "coalition", "result", "epochs broken", "own epochs opened", "detail"],
    rows.map((r) => [
      r.scheme, r.coalition.map(who).join(", "), won(r.result), epochs(r.result.epochs_broken),
      `${r.own_epochs_opened} of ${r.own_epochs}`, r.result.detail,
    ]), { class: "costs" });
}

// a grid of attackers by victims for each scheme and signing setting
function exp6(rows) {
  return h("div", { class: "columns" },
    groups(rows, (r) => `${r.scheme}, ${r.signed ? "signed" : "unsigned"}`).map(([name, games]) => {
      const attackers = [...new Set(games.map((g) => g.attacker))];
      const victims = [...new Set(games.map((g) => g.victim))];
      const cell = (a, v) => {
        const game = games.find((g) => g.attacker === a && g.victim === v);
        if (!game) return h("td", { class: "cell" }, "");
        if (!game.result) return h("td", { class: "cell", title: `skipped: ${game.skipped}` }, "–");
        const bad = game.result.adversary_won;
        return h("td", { class: `cell ${bad ? "bad" : "good"}`, title: game.result.detail }, bad ? "✕" : "✓");
      };
      return h("div", {}, h("h4", {}, name),
        table(["attacker \\ victim", ...victims.map(who)],
          attackers.map((a) => h("tr", {}, h("th", {}, who(a)), victims.map((v) => cell(a, v)))), { class: "matrix" }),
        h("p", { class: "hint" }, "✓ forgeries rejected · ✕ one accepted · – skipped (hover for the reason)"));
    }));
}

// for each scheme and fault: leaked epoch (rows) by readable epoch (columns)
function exp7(rows) {
  return h("div", { class: "columns" },
    groups(rows, (r) => `${r.scheme}, ${r.fault}`).map(([name, games]) => {
      const all = games.map((g) => g.leaked_epoch);
      return h("div", {}, h("h4", {}, name),
        table(["leaked key of \\ also reads", ...all.map((e) => `e${e}`)],
          games.map((g) => h("tr", {}, h("th", { title: g.result.detail }, `e${g.leaked_epoch}`),
            all.map((e) => {
              const broken = g.result.epochs_broken.includes(e);
              const own = e === g.leaked_epoch;
              return h("td", { class: `cell ${broken ? "bad" : own ? "member" : ""}`, title: g.result.detail }, broken ? "✕" : own ? "key" : "·");
            }))), { class: "matrix" }));
    }));
}

const RENDERERS = { exp4_secrecy: exp4, exp5_collusion: exp5, exp6_forgery: exp6, exp7_leaked_key: exp7 };

async function showResult(name, holder) {
  try {
    const data = await api(`/api/experiments/results?name=${name}`);
    if (!data.rows) {
      holder.replaceChildren(h("p", { class: "hint" }, "No result file: this experiment's output is all it produces."));
      return;
    }
    let body;
    try {
      body = RENDERERS[name] ? RENDERERS[name](data.rows) : generic(data.rows);
    } catch {
      body = generic(data.rows); // the file's fields changed
    }
    holder.replaceChildren(
      h("p", {}, h("code", {}, data.path), ` · written ${data.written} · ${data.rows.length} rows`),
      body,
    );
  } catch (error) {
    holder.replaceChildren(h("p", { class: "error-box" }, error.message));
  }
}

export async function experimentsPage(app, root, alive) {
  const data = await api("/api/experiments");
  const job = data.job;
  app.forms.result ??= null;
  const output = h("pre", { class: "output", tabindex: 0 });
  const status = h("p", {});
  const results = h("div", {});

  const choose = (name) => {
    app.forms.result = name;
    results.replaceChildren(h("p", { class: "hint" }, "reading…"));
    showResult(name, results);
  };
  const run = async (name) => {
    app.forms.result = name === "run_all" ? app.forms.result : name;
    await app.call("/api/experiments/run", { name });
  };

  const list = table(
    ["experiment", "command", "result file written", ""],
    data.experiments.map((e) => [
      e.name,
      h("div", {}, h("code", {}, e.command), h("div", { class: "hint" }, `same as: ${e.same_as}`)),
      e.result ? button(e.result.written, () => choose(e.name), { class: "link", title: "show this file" }) : "no file",
      button(e.name === "run_all" ? "Run all" : "Run", () => run(e.name), { disabled: job.running, class: e.name === "run_all" ? "primary" : "" }),
    ]),
    { class: "experiments" },
  );

  root.append(
    h("h2", {}, "Experiments"),
    h("p", { class: "hint" }, "They write results/<name>.json. They report success even when a summary says UNEXPECTED, so read the printed summaries."),
    list,
    h("div", { class: "toolbar" }, status, button("Cancel run", () => app.call("/api/experiments/cancel"), { disabled: !job.running, class: "danger" })),
    output,
    h("h3", {}, "Results"),
    results,
  );
  if (app.forms.result) showResult(app.forms.result, results);
  else results.append(h("p", { class: "hint" }, "Run an experiment, or click the time of a result file."));

  let offset = 0;
  const follow = async () => {
    if (!alive()) return;
    let chunk;
    try {
      chunk = await api(`/api/experiments/output?offset=${offset}`);
    } catch (error) {
      status.textContent = error.message;
      return;
    }
    if (!alive()) return;
    offset = chunk.next;
    for (const line of chunk.lines) {
      output.append(h("span", { class: line.includes("UNEXPECTED") ? "unexpected" : "" }, `${line}\n`));
    }
    if (chunk.lines.length) output.scrollTop = output.scrollHeight;
    if (!chunk.run) status.textContent = "Nothing has run since the server started.";
    else if (chunk.running) status.textContent = `${chunk.name} is running since ${chunk.started}…`;
    else if (chunk.cancelled) status.textContent = `${chunk.name} was cancelled (started ${chunk.started}).`;
    else status.textContent = `${chunk.name} ended with exit status ${chunk.returncode} (started ${chunk.started}).`;
    if (chunk.running) setTimeout(follow, 500);
    else if (job.running) app.renderView(); // it just ended: refresh files and buttons
  };
  follow();
}
