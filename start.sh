#!/bin/bash
# Start Agent Trail (Linux, or macOS from a terminal). The first run sets up .venv in this folder.
cd "$(dirname "$0")" || exit 1
if [ ! -x .venv/bin/python ]; then
  echo "Setting up Agent Trail for the first time…"
  python3 -m venv .venv && .venv/bin/python -m pip install --quiet -r requirements.txt || exit 1
fi
exec .venv/bin/python -m agent_trail start "$@"
