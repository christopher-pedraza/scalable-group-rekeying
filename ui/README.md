# Demo UI

A local web page over the code in `src/`. It shows what the core computes and
reimplements none of it: no rekeying, tree logic, secrecy check, attack or cost
counting of its own.

```bash
./run.sh                  # starts the server and opens the browser
./run.sh --no-browser     # only prints the address
./run.sh --port 9000      # default 8137; 0 picks a free port
```

Python standard library and plain HTML, CSS, JavaScript and SVG. No build step, and
nothing is loaded from the network. After one `uv sync`, it runs offline.

## How the UI uses the core

| On screen | Core call |
|---|---|
| Start group | `make_scheme(name, SchemeConfig(...))`, then `Simulator(scheme, [observer]).init(1..n)` |
| Join, leave, rejoin, bulk, queue | `Simulator.apply(Batch(...))`: one batch if asked and `scheme.supports_batch`, else one per event |
| Tree | `scheme.snapshot(viewer)`. A member's view of a past epoch: replay a copy to that epoch, then `snapshot(viewer)` |
| Costs | `RekeyOutcome.cost`. Size of one message: `CostCounter().finish(messages=[m]).bytes_on_wire` |
| Rekey messages | `RekeyOutcome.messages`; signature checked with `crypto.verify` and `scheme.public_key` |
| Opening a wrap | `crypto.unwrap` with `wrap_context`, using keys the perspective knows |
| Who can read | `verifier.closure(ring keys, transcript, dh)`, then `verifier.can_read` |
| Send a message | `scheme.member_group_key(sender)`, then `crypto.seal` with a random nonce. Kept apart from `transcript.data` |
| Verifier | `Verifier.after_apply` after every event; for 2048 bits or more than 128 members, `Verifier.check_history` on a frozen copy, on request |
| Attack games | `games.collusion`, `forged_rekey`, `leaked_key` on replayed copies, with signing on and off |
| Broken scheme | `SchemeConfig(fault=...)` for each of `scheme.supported_faults`, then a script from `data/faults.json` |
| Compare | the session's events on a fresh `Simulator` per scheme |
| Experiments | `python -m experiments.<name>` as a subprocess, then `results/<name>.json` |
| Random churn | `workload.random_events` and `batch_by_interval` |

**Replay** is the one idea behind several features: a session is its setup, seed and
log of events, so `replay()` in `session.py` builds an identical disposable copy.
Games, past views, cost previews and saved files all use it.

**Keys.** The browser gets fingerprints (first 8 hex characters of SHA-256). With
"reveal keys" on, the server adds values for the selected perspective only: its ring
history, plus what the closure derives. The filtering is in `views.py`
(`Knowledge.key`). Signing keys are never read. Wraps, blinded keys and signatures are
public and always sent.

## Files

| File | Holds |
|---|---|
| `server.py` | HTTP on 127.0.0.1, static files, host and origin checks |
| `api.py` | one method per route, locking, background check |
| `session.py` | the group on screen: simulator, verifier, log, replay, limits |
| `access.py` | perspectives, closures (cached, one at a time), who reads what |
| `views.py` | core objects to JSON, and which key values may leave |
| `attacks.py`, `compare.py`, `scenarios.py`, `jobs.py` | games and faults, comparison and batch preview, scenarios, experiment runs |
| `live.py` | the live experiments page (`static/live.html`, `./run.sh --live`): a small version of each experiment, recorded as steps |
| `static/` | the page; `js/layout.js` places tree nodes, `js/tree.js` draws them, `js/views/` has one file per tab |

## Data files (read again on every use)

| File | Content |
|---|---|
| `data/comparison.json` | the qualitative comparison table |
| `data/scenarios/*.json` | guided scenarios |
| `data/faults.json` | the event script run for each fault |
| `data/glossary.json` | tooltips, and what the verifier assumes |

A scenario is `{"title", "setup", "steps": [{"caption", "actions", "view"}]}`.
`setup` takes the fields of the setup panel. Actions, one key each:
`{"events": [{"kind": "leave", "member": 5}], "grouped": false}`,
`{"queue": [...]}`, `{"apply_queue": {"grouped": true}}`,
`{"send": {"sender": 1, "text": "hi"}}`,
`{"game": {"name": "leaked_key", "epoch": 0}}` (games run only on the step shown).
`view` takes `tab`, `epoch`, `member`, `viewer`, `viewer2`, `reveal`.

## Limits of this UI

TGDH: warning above 256 members, refused above 1024. Other schemes: 4096. Trees
collapse to fit; click a node to open it. All runs are seeded, so they are
**reproducible, not secure**. Times shown for batch windows are logical steps, not
measurements.

## Tests

`tests/test_ui_*.py` and `tests/test_demo.py` run the server over HTTP against the
real core. The page code is syntax-checked and its layout tested with node (skipped
without node). Nothing is tested in a browser.
