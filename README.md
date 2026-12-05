# Scalable group rekeying

Implements and compares three group rekeying schemes:

- **Star**: a key server shares a key with each member, and wraps every new group key
  once per member.
- **LKH** (Logical Key Hierarchy): the key server keeps a tree of keys, so a change
  replaces only the keys on one path.
- **TGDH** (Tree-based Group Diffie–Hellman): no key server. Members build a binary
  tree of Diffie–Hellman keys together.

A verifier checks every run for forward and backward secrecy and for key reuse. Attack
games test collusion, forged rekey messages and leaked group keys. Seven experiments
measure cost and security. A local web UI lets you run all of this and watch it.

## Requirements

- [uv](https://docs.astral.sh/uv/), the Python package manager. It also installs the
  right Python (3.12) if your system doesn't have it.
- A web browser.
- Linux, macOS or Windows.

### Install uv (skip if `uv --version` already works)

```bash
# Linux and macOS
curl -LsSf https://astral.sh/uv/install.sh | sh
```

```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

Then open a new terminal so that `uv` is on your `PATH`. For other ways to install it,
see the [uv installation guide](https://docs.astral.sh/uv/getting-started/installation/).

## Setup

```bash
git clone https://github.com/christopher-pedraza/scalable-group-rekeying.git
cd scalable-group-rekeying
uv sync
```

`uv sync` creates `.venv/` with Python 3.12 and the exact versions in `uv.lock`. It
needs a network connection the first time. After that, everything runs offline.

## Run the demo

```bash
./run.sh            # Linux and macOS
```

```bash
uv run python demo.py    # any system, Windows included
```

This starts a local server and opens the demo in your browser. If no browser opens,
go to the address printed in the terminal (by default <http://127.0.0.1:8137/>). Stop
it with `Ctrl+C`.

| Option | Effect |
|---|---|
| `--live` | opens the live experiments page instead of the main UI |
| `--no-browser` | prints the address without opening a browser |
| `--port PORT` | listens on another port (default 8137; `0` picks a free one) |

For example: `./run.sh --live`, or `uv run python demo.py --live` on Windows.

The server prints the addresses of both pages, so you can switch between them in the
browser:

- **Main UI** (`/`): build a group with any scheme, then add joins, leaves and
  rejoins. It shows the key tree, every rekey message, who can read each epoch, the
  verifier's result, the attack games and a cost comparison. Under **Scenarios**,
  guided walkthroughs step through the main ideas. Press `?` to list the keyboard
  shortcuts.
- **Live experiments** (`/live.html`): small versions of the seven experiments,
  played step by step on groups small enough to draw.

All runs use a fixed seed, so they are reproducible. They are not meant to be secure.

## Run the experiments

```bash
uv run python -m experiments.run_all
```

This runs all seven experiments in order, prints a summary line for each case, and
writes the full results to `results/<experiment>.json`. Each line ends in "as expected"
or "UNEXPECTED". It takes about 10 minutes, mostly for experiment 1 on groups of up to
1024 members. To run one experiment, use its module name, for example
`uv run python -m experiments.exp7_leaked_key`.

| # | Module | Question |
|---|---|---|
| 1 | `exp1_scaling` | How does the cost of a join and a leave grow with the group size? |
| 2 | `exp2_degree` | How does the degree of LKH's tree change its cost? |
| 3 | `exp3_batch` | What does batching save, and how long do leavers keep access? |
| 4 | `exp4_secrecy` | Does the verifier pass a correct run and catch each injected fault? |
| 5 | `exp5_collusion` | Can former members who pool their keys read an epoch none of them was in? |
| 6 | `exp6_forgery` | Can a current member make another accept a forged rekey message? |
| 7 | `exp7_leaked_key` | If one group key leaks, can an outsider read any other epoch? |

## Report figures and numbers

After the experiments, run these from the repository root, in this order:

```bash
uv run python -m figures.report_data     # extra measurements, about 7 minutes
uv run python -m figures.random_check    # verifier on random workloads, several minutes
uv run figures/make_figures.py           # draws the figures
```

- `report_data` runs the schemes again for the numbers the experiments don't give:
  known-answer test vectors (it exits with an error if one doesn't match), the LKH
  example trees, bytes on the wire with TGDH's 2048-bit group, small groups, and
  primitive timings. It writes `results/report_data.json`.
- `random_check` runs the verifier on random workloads for every scheme and writes
  `results/random_check.json`. No figure uses it.
- `make_figures` runs no scheme code. It only draws the JSON files above into
  `results/figures/` (PNG and PDF), so run it after the other two. It needs
  matplotlib, which `uv run` installs into a separate environment the first time,
  without changing the project's environment.

| Figure | Data |
|---|---|
| `fig_scaling` | experiment 1: wraps per join and per leave for Star and LKH, against their formulas |
| `fig_tgdh` | experiment 1: TGDH's exponentiations per join and per leave, against 2h − 2 for the measured height h |
| `fig_degree_batch` | experiments 2 and 3: LKH's tree degree, and batching |
| `fig_bytes` | `report_data`: bytes per event, TGDH with the 2048-bit group |
| `fig_tree` | `report_data`: an LKH join and leave on the example from Wong et al. |

All runs are seeded, so every count and byte size comes out the same on every run.
Only the timings in `report_data.json` depend on the machine.

## Animations (optional)

`visualizer/index.html` plays prerecorded animations of each scheme and of the security
experiments. Open the file in a browser; it needs no server. See
[visualizer/VISUALIZER_README.md](visualizer/VISUALIZER_README.md).

## Tests and checks

```bash
uv run pytest                                      # tests
uv run ruff check . && uv run ruff format --check . && uv run mypy   # lint, format, types
```

## Repository layout

| Path | Contents |
|---|---|
| `src/scalable_group_rekeying/` | the schemes (`star.py`, `lkh.py`, `tgdh.py`), shared types and crypto, the simulator, the verifier, the attack games and the random workload |
| `experiments/` | the seven experiments, and `run_all.py` |
| `figures/` | the extra report numbers and the figures |
| `ui/` | the demo's server (Python standard library) and page (`ui/static/`). See [ui/README.md](ui/README.md) |
| `visualizer/` | the animations, and the script that generates them from the code |
| `tests/` | the tests |
| `demo.py`, `run.sh` | the demo's entry point |

## Known limitations

- Application messages are encrypted but not signed. Any holder of the group key can
  send a message that looks like it came from another member. Authenticating the
  sender of application data is out of scope.
- By default, TGDH uses a small toy Diffie–Hellman group so that it runs fast. The UI
  can switch to a 2048-bit group in its setup panel. Neither is meant for real use.
