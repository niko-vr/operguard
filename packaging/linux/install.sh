#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
BIN="$ROOT/operguard"
if [[ ! -x "$BIN" ]]; then
  echo "operguard binary not found next to install.sh" >&2
  exit 1
fi
"$BIN" install
echo
echo "Installed. Open a new shell, then run: operguard doctor"
echo "Hook setup: operguard init all --root /path/to/workspace"
