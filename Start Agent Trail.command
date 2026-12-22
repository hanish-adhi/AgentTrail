#!/bin/bash
# Double-click this file to start Agent Trail (macOS).
# The first time, it sets up a private Python environment in this folder (needs internet once).
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is needed. Install it from https://www.python.org/downloads/ and double-click this file again."
  read -r -p "Press Return to close." _; exit 1
fi
if [ ! -x .venv/bin/python ]; then
  echo "Setting up Agent Trail for the first time (about a minute)…"
  python3 -m venv .venv && .venv/bin/python -m pip install --quiet --upgrade pip \
    && .venv/bin/python -m pip install --quiet -r requirements.txt || {
      echo "Setup failed. Check your internet connection and try again."; read -r -p "Press Return to close." _; exit 1; }
fi
exec .venv/bin/python -m agent_trail start
