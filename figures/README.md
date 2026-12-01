# Report numbers and figures

Run from the repository root, in this order.

```bash
uv run python -m experiments.run_all     # experiments 1-7, about 9 minutes
uv run python -m figures.report_data     # test vectors and extra measurements
uv run python -m figures.random_check    # verifier on 100 random seeds per scheme
uv run figures/make_figures.py           # figures, into results/figures/
```

Everything is written to `results/`. All runs are seeded, so counts and bytes repeat
exactly. The primitive timings in `report_data.json` depend on the machine.

`make_figures.py` declares its own dependency (matplotlib) at the top of the file.
The first run downloads it; the project's environment is not changed.
