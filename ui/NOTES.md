# UI notes

Working notes for the demo UI. Built 2026-11-29 on branch `ui` at `af470c6`. All
features of the task are built or blocked by a stub. Nothing was committed.

- Try it: `./run.sh`
- Checks: `uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest` (396 pass)
- How it uses the core: [README.md](README.md)

## To do (you)

1. Click through the checklist below in a real browser. **No browser was used.**
2. Write `ui/data/comparison.json`: every cell is empty.
3. Apply or reject the shared-file changes under "Proposed diffs".
4. Read the captions in `ui/data/scenarios/` and rewrite them in your words.
5. Create the commit(s); log the AI use (file list at the end).
6. Tell Zeyad: the architecture document assigns `ui/static/index.html` to them, and
   it is built now.

## What exists in the core (at `af470c6`)

| Part | State | Effect on the UI |
|---|---|---|
| `types.py`, `crypto.py`, `costs.py`, `scheme.py` | working | used as is |
| `tgdh.py`, `simulator.py`, `verifier.py`, `games.py` | working | used as is |
| `star.py`, `lkh.py` | stubs: can be created, `init` raises `NotImplementedError` | "not implemented yet" |
| `workload.py` | stub | random churn says "not implemented yet" |
| experiments 4–7 | working, write `results/<name>.json` | run and drawn |
| experiments 1–3 | print "not implemented yet", no result file | output only |

## Feature status

| # | Feature | Status |
|---|---|---|
| – | Entry point (`run.sh`, `demo.py`, `--port`, `--no-browser`) | done |
| 1 | Setup | done |
| 2 | Membership, bulk, cost comparison | done. "One batch" has only been run against TGDH, which cannot batch |
| 3 | Tree view | done (TGDH). Star/LKH drawing tried on fixtures only |
| 4 | Timeline | done |
| 5 | Message inspector | done (TGDH). Wraps tried on hand-built messages only |
| 6 | Perspectives, reveal, walkthrough | done |
| 7 | Send a message | done |
| 8 | Verifier panel | done |
| 9 | Access matrix | done |
| 10 | Adversary builder | done (in the Perspectives tab) |
| 11 | Attack games | done |
| 12 | Broken-scheme mode | done for TGDH's two faults; other faults appear when a scheme declares them |
| 13 | Compare | done; Star and LKH columns **blocked** (stubs); table text is yours |
| 14 | Batch window | done |
| 15 | Experiments | done; experiments 1–3 have no results **(blocked: stubs)** |
| 16 | Guided scenarios | done, six files |
| 17 | Save and load | done |
| 18 | Random churn | **blocked** (`workload.py`); tested with hand-written events in its place |
| 19 | Presentation mode, shortcuts, reset | done |
| 20 | Export SVG/PNG | done, never run in a browser |
| 21 | Tooltips | done (terms in `data/glossary.json`) |

## Blocked items

| Blocked | By | What happens now |
|---|---|---|
| Everything Star or LKH | `star.py`, `lkh.py` | choosing one answers "not implemented yet" and keeps the current group |
| Random churn | `workload.py` | the panel says so |
| Experiment 1–3 charts | experiment stubs | their output is shown |

### When Star, LKH and the workload land

No UI change should be needed. Check these, as they have never run against real code:

- The schemes must declare `supported_faults`; the UI offers only what they declare.
- Tree with wrap edges, inspector wraps, "reveal keys" on wraps.
- Batch mode, "Compare costs", and the batch window as a real single batch.
- Star with many members: a per-event check over 2 s switches that session to
  on-request checks.
- Each new fault has a script in `data/faults.json` that actually exposes it. The
  current ones for `wrap_under_departed` and `skip_ancestor` are one leave, a guess.
- `experiments/common.SCHEMES` and the `EXPECTED` tables in exp4 and exp7 (your
  files) still list TGDH only.
- Random churn with the real `workload.py`, with and without a batch interval.

## Missing interfaces

None blocks a feature. These would remove a detour or make a view more faithful.

```python
# verifier.py: how the closure reached each value
@dataclass(frozen=True)
class Derivation:
    value: bytes
    epoch: Epoch  # of the message that made the step possible
    wrapper: bytes | None  # unwrap step: the key that opened the wrap
    child: bytes | None  # DH step: the secret used
    sibling_bk: bytes | None  # DH step: the blinded key used


def explain(
    known: Iterable[bytes], transcript: Transcript, dh: DHParams
) -> tuple[Derivation, ...]: ...
```
Why: the TGDH walkthrough pairs a child secret with a sibling blinded key by the refs
the messages publish, and shows the ring's values. It does not show that the closure
took that very step. It never recomputes the DH value.

```python
# scheme.py: who learned what from each message
RekeyOutcome.learned: tuple[tuple[int, MemberId, tuple[KeyRef, ...]], ...]
#                           message index, member, refs
```
Why: the inspector can say what a perspective holds or can open, but not from which
message a member learned a key (`deliver()` must not be called to find out).

```python
def wire_size(msg: RekeyMessage) -> int: ...  # costs.py


SCHEME_NAMES: tuple[str, ...]  # scheme.py
```
Why: the UI builds a one-message `CostCounter` to get a size, and repeats the three
scheme names.

Experiments 1–3: save rows with `common.save_results("<module name>", rows)` and the UI
shows them as a table without changes.

## Proposed diffs (not applied)

`pyproject.toml` (checked on a copy: all four checks pass with it). Without it, mypy
checks `ui/` only through the tests that import it.

```diff
 [tool.pytest.ini_options]
 testpaths = ["tests"]
+pythonpath = ["."]
 
 [tool.mypy]
 strict = true
-files = ["src", "tests", "experiments"]
+files = ["src", "tests", "experiments", "ui", "demo.py"]
```

`README.md`

````diff
+## Demo
+
+```bash
+./run.sh                 # starts the UI and opens it in a browser
+./run.sh --no-browser    # only prints the address
+./run.sh --port 9000
+```
+
+It runs offline once `uv sync` has run, using only the Python standard library and no
+external assets. See [ui/README.md](ui/README.md).
+
 Running the experiments
````

`.gitignore`: no change needed.

## Where the architecture document differs from the code

The code was followed.

| Document says | Code |
|---|---|
| §1–2: TGDH, verifier, games, simulator, experiments still to do (`a12648d`) | all implemented at `af470c6`; only Star, LKH, workload and exp1–3 are stubs |
| §3.1: `BlindedKey.member` is planned | it exists |
| §2: experiments write `results/*.csv` (committed) and plot, maybe with matplotlib | `results/<module>.json`, ignored by git, no plots; exp1–3 write nothing |
| §3.6: all three schemes are stubs; faults per scheme in §4 | the Star and LKH stubs declare no faults yet |
| §6: `POST /api/new {scheme, n, d, fault, sign}` | `{scheme, seed, n, degree, group, sign, fault}` |
| §6: `POST /api/event {kind, member}` | `{events: [...], grouped}`; the single form is accepted too |
| §6: the page reads only `to_jsonable(Snapshot)` | the tree does; other views get fields picked in `ui/views.py` |
| §2: `demo.py` offers headline, UI and experiments | UI only, as asked; add a terminal step in `demo.main` |
| §2: `run.sh` is `uv sync --locked && uv run python demo.py` | now syncs offline first and runs with `--no-sync` |
| §7.2: `test_conformance.py`, `test_layers.py`, `CODEOWNERS` | still not written |

## Decisions taken

- The seed is always a number, so every session replays. All runs are labelled
  "reproducible, not secure".
- History checks run after every event with the toy group up to 128 members. With 2048
  bits, above that, or after a check took over 2 s, they run on request. The check gets
  a frozen copy of rings, transcript and records, and calls `Verifier.check_history`.
- TGDH: warning above 256, refused above 1024. Other schemes: 4096 (a UI limit).
- "One batch" stays selectable for a scheme that cannot batch: it applies one at a time
  and is labelled. The comparison keeps your grouping, so Star and LKH get real batches.
- Compare replays the current group's events on all schemes, without faults. There are
  no separate compare controls.
- Event times are a logical step counter, not seconds.
- Only a current member can send. Sends are logged, so loading a session replays them
  (with new random nonces).
- A pool of former members counts as a member of an epoch if any one of it was.
- A fault button replaces the group on screen and uses at least 4 members.
- Access is computed for the first 48 people (8 with 2048 bits); the rest on a button.
- Experiments run with the server's own Python (`python -u -m experiments.<name>`), so
  no `uv` network lookup can happen. The page shows both forms of the command.
- Random churn restarts a group that already has events, because `random_events` is
  told only the initial members.
- A broken session can be viewed but not changed.
- No browser is opened on Linux without `DISPLAY`, `WAYLAND_DISPLAY` or `BROWSER`.

## Click-through checklist

Start with `./run.sh`: a TGDH group of 8 with seed 1 appears. Keys: `?` lists
shortcuts; `1`–`9`, `0` switch the first ten tabs.

| # | Do | Look for |
|---|---|---|
| entry | `./run.sh`; again with `--no-browser`; again with `--port 9000`; Ctrl+C | browser opens; address printed; "Stopped." |
| 1 | Setup: new random seed, start; pick STAR and start; tick "Sign" off, start | seed in the top bar; "not implemented yet", group unchanged; "unsigned" |
| 2 | Join, Leave, Rejoin; Bulk: 2 joins, 2 leavers, "Compare costs", Apply | tree changes; "tgdh cannot batch", one-at-a-time costs |
| 3 | Click a leaf; wheel, drag, Fit; click inner nodes; start n = 200 | path and dashed co-path; sponsor tag; collapsed triangles with counts |
| 4 | Click timeline chips; Timeline tab; ← → | tree at that epoch; separate symmetric and public-key columns |
| 5 | Rekey messages: epoch 0, "Next message"; "Seen by" u1 | arrows from the sender; signature verifies; root blinded key "empty on purpose" |
| 6 | Perspectives: A = u1, B = a former member; Reveal keys; "Which key opens what" | readable strips; values only with reveal; parent = sibling bk ^ child secret |
| 7 | Send from u1; u2 leaves; send again | u2 reads the first only; eavesdropper only ciphertext |
| 8 | Verifier tab; then a 2048-bit group and "Run the full check now" | PASS; "NOT FULLY CHECKED" until the run ends, page stays usable |
| 9 | Access matrix | shaded member cells have ✓, others · |
| 10 | Perspectives, adversary builder: epoch key; pooled former members | readable epochs; "key given"; reached nodes on the small tree |
| 11 | Attacks: each game | two columns, signing on and off; forgery differs |
| 12 | Attacks: `no_sponsor_refresh`, then `stale_key_reuse` | `key_reuse` violations; for the first, key of epoch 0 also reads epoch 2 |
| 13 | Compare after a few events; Per event / Cumulative; hover a chart | TGDH column; Star and LKH "not implemented yet"; empty table cells |
| 14 | Tick "queue events", Queue Leave u3, send from u1, Apply queue | "queued, not applied"; u3 reads that message, "was queued to leave" |
| 15 | Experiments: Run `exp5_collusion`; Run all; Cancel; click a file time | live output; exact command; table and write time |
| 16 | Scenarios: start each, step with → and ←, `r` | captions, tab follows the step, game results shown |
| 17 | Save session file, change things, load the file | same timeline and fingerprints |
| 18 | Side panel, Random churn | "not implemented yet" |
| 19 | `p`, `t`, `s`, `r` | large high-contrast text; dark and light readable; reset |
| 20 | Tree "Save SVG" and "Save PNG"; same on a compare chart; open the files | complete, styled picture |
| 21 | Hover dotted terms (epoch, sponsor, co-path, blinded key) | definitions; also listed under `?` |

## What could not be verified

- **Anything visual.** No browser, screenshot or automation was used. The page code was
  syntax-checked, and run in node against a throwaway fake DOM (not in the repo) which
  drove every tab, every scenario step and most controls against the real server with
  no errors (not the experiments' "Run all" and "Cancel", which are tested through the
  API). That shows no JavaScript exceptions on those paths, and nothing about layout, CSS, SVG
  appearance, mouse zoom and pan, focus, file dialogs, downloads, PNG export, or
  contrast in presentation mode.
- Chart colours passed a colour-blindness validator on light and dark surfaces. Tree
  colours were not validated.
- Whether large trees stay legible on a projector. The tree shows up to 24 leaves at
  once (17 in presentation mode) before collapsing; change `budget` in `js/tree.js`.
- Star, LKH, real batches, `workload.py`, experiments 1–3: see "Blocked items".
- Offline start: `./run.sh` ran with every proxy pointing at a closed port, and a trace
  showed no connection outside this machine. The network was not physically cut (this
  machine does not allow an unprivileged network namespace).
- The browser auto-open was tested with a stand-in; no real browser was launched.
- GitHub CI, macOS and Windows were not run. The node-based tests skip without node.
- `tests/test_ui_*` expect the shipped scenario and fault files to work: editing those
  files can make a test fail, which then points at the edit.

## Ideas, not built

- Two epochs' trees side by side, with differences marked.
- Animate how one member climbs its path from the co-path blinded keys.
- "Who learned what from this message" (needs `RekeyOutcome.learned`).
- Record the current session as a new scenario file.
- A replay-attack game (`games.py` has none).
- The interval-vs-vulnerability-window chart from experiment 3 inside the batch window.
- A talk timer and presenter notes per scenario step.
- Zoom to the changed part of a large tree automatically.

## Files created or changed (for the AI-use disclosure)

Written with Claude Code on 2026-11-29. Nothing in `src/`, `experiments/` or the
existing tests was touched.

- Changed: `demo.py`, `run.sh`
- New tests: `tests/test_demo.py`, `tests/test_ui_support.py`, `test_ui_server.py`,
  `test_ui_keys.py`, `test_ui_replay.py`, `test_ui_features.py`, `test_ui_page.py`
- New, Python: `ui/__init__.py`, `server.py`, `api.py`, `session.py`, `access.py`,
  `views.py`, `attacks.py`, `compare.py`, `scenarios.py`, `jobs.py`
- New, page: `ui/static/index.html`, `style.css`, `package.json`, `js/main.js`,
  `dom.js`, `sidebar.js`, `tree.js`, `layout.js`, `charts.js`, `export.js`,
  `js/views/` (`access`, `attacks`, `common`, `compare`, `experiments`, `inspector`,
  `perspectives`, `scenarios`, `send`, `timeline`, `tree`, `verifier`)
- New, data and docs: `ui/data/comparison.json`, `faults.json`, `glossary.json`,
  `scenarios/01`–`06`, `ui/fixtures/` (two snapshots and a README), `ui/README.md`,
  `ui/NOTES.md`
