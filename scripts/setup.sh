#!/bin/sh
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
# Initialise hdk config, inventory, and secret backend (S4.2). See scripts/setup.py.
py=${HDK_PYTHON:-}
if [ -z "$py" ]; then
  venv="${XDG_DATA_HOME:-$HOME/.local/share}/hdk/venv/bin/python"
  if [ -x "$venv" ]; then py="$venv"; else py="python3"; fi
fi
exec "$py" -E -B "$(cd "$(dirname "$0")" && pwd)/setup.py" "$@"
