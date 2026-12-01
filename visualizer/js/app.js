// Playback, keyboard and the controls around the stage.
"use strict";

(() => {
  const BUFFER = 1500; // still frame before and after a run, in real time at any speed
  const SPEEDS = [0.5, 1, 1.5];
  const $ = (id) => document.getElementById(id);

  const stage = $("stage");
  const scenes = window.SCENES;
  const player = {
    scene: null,
    starts: [],
    index: 0, // step on screen
    t: 0, // milliseconds into the step, at 1x
    phase: "run", // "lead" | "run" | "tail"
    held: 0, // real milliseconds spent in a buffer
    playing: false,
    single: false, // stop at the end of this step
    speed: 1,
  };
  const layers = [0, 1, 2].map(() => stage.appendChild(document.createElementNS(stage.namespaceURI, "g")));
  let shown = []; // the markup each layer holds
  let drawn = "";
  let last = null;

  const step = () => player.scene.steps[player.index];
  const lastIndex = () => player.scene.steps.length - 1;
  const atStart = () => player.index === 0 && player.t === 0;
  const atEnd = () => player.index === lastIndex() && player.t >= step().ms;

  function draw() {
    const key = `${player.scene.id}|${player.index}|${player.t}`;
    if (key !== drawn) {
      drawn = key;
      window.Stage.frame(player.scene, player.starts, player.index, player.t).forEach((markup, i) => {
        if (markup !== shown[i]) layers[i].innerHTML = shown[i] = markup;
      });
    }
    status();
  }

  // seconds of a whole run at the chosen speed, and how far into it we are
  function timing() {
    const lengths = player.scene.steps.map((s) => s.ms);
    const run = lengths.reduce((a, b) => a + b, 0);
    let done = lengths.slice(0, player.index).reduce((a, b) => a + b, 0) + player.t;
    done /= player.speed;
    if (player.phase === "lead") done = player.held;
    else if (!atStart()) done += BUFFER;
    if (player.phase === "tail") done += player.held;
    return [done / 1000, (run / player.speed + 2 * BUFFER) / 1000];
  }

  function status() {
    const [done, total] = timing();
    $("play").textContent = player.playing ? "❚❚ Pause" : "▶ Play";
    const buffer = player.playing && player.phase !== "run" ? ` · ${player.phase}-in/out buffer` : "";
    $("time").textContent =
      `Step ${player.index + 1}/${player.scene.steps.length} · ${done.toFixed(1)} s of ${total.toFixed(1)} s clip${buffer}`;
    $("progress").style.width = `${Math.min(100, (100 * done) / total)}%`;
  }

  function tick(now) {
    const dt = last === null ? 0 : Math.min(now - last, 100);
    last = now;
    if (player.playing) advance(dt);
    draw();
    if (player.playing) requestAnimationFrame(tick);
    else last = null;
  }

  function advance(dt) {
    if (player.phase === "lead") {
      player.held += dt;
      if (player.held >= BUFFER) player.phase = "run";
    } else if (player.phase === "tail") {
      player.held += dt;
      if (player.held >= BUFFER) {
        player.held = BUFFER;
        player.playing = false;
      }
    } else {
      player.t += dt * player.speed;
      if (player.t < step().ms) return;
      if (player.single) {
        player.t = step().ms;
        player.playing = false;
      } else if (player.index < lastIndex()) {
        player.index += 1;
        player.t = 0;
      } else {
        player.t = step().ms;
        player.phase = "tail";
        player.held = 0;
      }
    }
  }

  function go() {
    player.playing = true;
    last = null;
    requestAnimationFrame(tick);
  }

  function pause() {
    player.playing = false;
    draw();
  }

  function reset() {
    Object.assign(player, { index: 0, t: 0, phase: "run", held: 0, playing: false, single: false });
    draw();
  }

  function toggle() {
    if (player.playing) return pause();
    // a finished run starts again
    if (atEnd() && (player.phase !== "tail" || player.held >= BUFFER)) reset();
    player.single = false;
    if (atStart() && player.phase !== "lead") Object.assign(player, { phase: "lead", held: 0 });
    go();
  }

  // Right: finish the step that is moving, or else play the next one
  function forward() {
    if (player.playing) {
      if (player.phase === "lead") Object.assign(player, { phase: "run", t: 0 });
      player.t = step().ms;
      player.phase = "run";
      return pause();
    }
    if (player.t >= step().ms) {
      if (player.index === lastIndex()) return;
      player.index += 1;
      player.t = 0;
    }
    Object.assign(player, { phase: "run", single: true });
    go();
  }

  // Left: the finished picture of the step before
  function back() {
    player.playing = false;
    player.phase = "run";
    if (player.index > 0) {
      player.index -= 1;
      player.t = step().ms;
    } else player.t = 0;
    draw();
  }

  function load(id) {
    const scene = scenes.find((s) => s.id === id) ?? scenes[0];
    player.scene = scene;
    player.starts = window.Stage.prepare(scene);
    drawn = "";
    for (const button of document.querySelectorAll("#scenes button")) {
      const current = button.dataset.id === scene.id;
      button.setAttribute("aria-current", current);
      if (current) button.scrollIntoView({ block: "nearest" });
    }
    document.title = `${scene.title} — rekeying animations`;
    if (location.hash.slice(1) !== scene.id) history.replaceState(null, "", `#${scene.id}`);
    reset();
  }

  function neighbour(delta) {
    const i = scenes.indexOf(player.scene);
    load(scenes[(i + delta + scenes.length) % scenes.length].id);
  }

  function setSpeed(speed) {
    player.speed = speed;
    for (const button of document.querySelectorAll("[data-speed]")) {
      button.setAttribute("aria-pressed", Number(button.dataset.speed) === speed);
    }
    status();
  }

  function setClean(on) {
    document.body.classList.toggle("clean", on);
  }

  function fullscreen() {
    if (document.fullscreenElement) document.exitFullscreen();
    else document.documentElement.requestFullscreen();
  }

  function build() {
    const list = $("scenes");
    let section = null;
    for (const scene of scenes) {
      if (scene.section !== section) {
        section = scene.section;
        const heading = document.createElement("h2");
        heading.textContent = section;
        list.append(heading);
      }
      const button = document.createElement("button");
      button.dataset.id = scene.id;
      button.textContent = scene.title.replace(/^.*? — /, `${scene.title.split(" — ")[0]}: `);
      button.addEventListener("click", () => load(scene.id));
      list.append(button);
    }
    for (const speed of SPEEDS) {
      const button = document.createElement("button");
      button.dataset.speed = speed;
      button.textContent = `${speed}x`;
      button.addEventListener("click", () => setSpeed(speed));
      $("speeds").append(button);
    }
    const actions = {
      play: toggle,
      back,
      forward,
      reset,
      clean: () => setClean(true),
      full: fullscreen,
      previous: () => neighbour(-1),
      next: () => neighbour(1),
    };
    for (const [id, action] of Object.entries(actions)) $(id).addEventListener("click", action);
    // keep the keyboard for playback, so Space never presses the last button again
    document.addEventListener("click", (event) => event.target.closest("button")?.blur());
    const keys = {
      " ": toggle,
      ArrowRight: forward,
      ArrowLeft: back,
      ArrowUp: () => neighbour(-1),
      ArrowDown: () => neighbour(1),
      r: reset,
      h: () => setClean(!document.body.classList.contains("clean")),
      f: fullscreen,
      Escape: () => setClean(false),
    };
    document.addEventListener("keydown", (event) => {
      if (event.ctrlKey || event.metaKey || event.altKey) return;
      const action = keys[event.key.length === 1 ? event.key.toLowerCase() : event.key];
      if (!action) return;
      event.preventDefault();
      if (!event.repeat || event.key.startsWith("Arrow")) action();
    });
    window.addEventListener("hashchange", () => load(location.hash.slice(1)));
  }

  build();
  load(location.hash.slice(1));
  setSpeed(1);
  // text is measured with the real fonts, so draw again once they are ready
  document.fonts?.ready.then(() => {
    drawn = "";
    draw();
  });

  // for scripted checks
  window.viz = {
    player,
    load,
    seek(index, t) {
      Object.assign(player, { index, t: t ?? player.scene.steps[index].ms, playing: false, phase: "run" });
      draw();
    },
  };
})();
