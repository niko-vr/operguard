#!/usr/bin/env bash
# Cross-compile a Windows zip from Linux using the MinGW target.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
DIST="$ROOT/dist"
mkdir -p "$DIST"
rustup target add x86_64-pc-windows-gnu >/dev/null
cargo build --release --target x86_64-pc-windows-gnu
STAGE="$DIST/windows-stage"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp target/x86_64-pc-windows-gnu/release/operguard.exe "$STAGE/"
cp packaging/windows/install.ps1 README.md LICENSE "$STAGE/"
ZIP="$DIST/operguard-v$VERSION-windows-x64.zip"
rm -f "$ZIP"
(cd "$STAGE" && zip -q "$ZIP" operguard.exe install.ps1 README.md LICENSE)
echo "wrote $ZIP"
