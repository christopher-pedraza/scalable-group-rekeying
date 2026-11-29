#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

# Use what is already installed, so that this works without a network. uv may
# download only when that is not enough (first run, or new dependencies).
uv sync --locked --offline --quiet 2>/dev/null || uv sync --locked
exec uv run --no-sync python demo.py "$@"
