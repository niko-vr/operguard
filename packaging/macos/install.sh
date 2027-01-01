#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
APP_SRC=""
if [[ -d "$ROOT/OperGuard.app" ]]; then
  APP_SRC="$ROOT/OperGuard.app"
elif [[ -d "$ROOT/../OperGuard.app" ]]; then
  APP_SRC="$ROOT/../OperGuard.app"
fi

mkdir -p "$HOME/Applications" "$HOME/.local/bin"
if [[ -n "$APP_SRC" ]]; then
  rm -rf "$HOME/Applications/OperGuard.app"
  cp -R "$APP_SRC" "$HOME/Applications/OperGuard.app"
  BIN="$HOME/Applications/OperGuard.app/Contents/MacOS/operguard"
else
  BIN="$ROOT/operguard"
fi
if [[ ! -x "$BIN" ]]; then
  echo "operguard binary not found" >&2
  exit 1
fi
"$BIN" install --prefix "$HOME/.local/bin/operguard"
echo
echo "Installed. Open a new shell, then run: operguard doctor"
echo "If macOS blocks the unsigned app, right-click OperGuard.app and choose Open once."
