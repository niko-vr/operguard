#!/usr/bin/env bash
# Build a ready-made package for the current OS. End users should not compile from source.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
DIST="$ROOT/dist"
mkdir -p "$DIST"
OS="$(uname -s)"
ARCH="$(uname -m)"

build_unix_bin() {
  cargo build --release
}

case "$OS" in
  Linux)
    build_unix_bin
    STAGE="$DIST/linux-stage"
    rm -rf "$STAGE"
    mkdir -p "$STAGE/operguard-$VERSION-linux-$ARCH"
    cp target/release/operguard "$STAGE/operguard-$VERSION-linux-$ARCH/"
    cp packaging/linux/install.sh "$STAGE/operguard-$VERSION-linux-$ARCH/"
    cp README.md LICENSE "$STAGE/operguard-$VERSION-linux-$ARCH/"
    chmod +x "$STAGE/operguard-$VERSION-linux-$ARCH/operguard" "$STAGE/operguard-$VERSION-linux-$ARCH/install.sh"
    tar -C "$STAGE" -czf "$DIST/operguard-v$VERSION-linux-$ARCH.tar.gz" "operguard-$VERSION-linux-$ARCH"

    DEB="$DIST/deb"
    rm -rf "$DEB"
    mkdir -p "$DEB/usr/bin" "$DEB/usr/share/doc/operguard" "$DEB/DEBIAN"
    cp target/release/operguard "$DEB/usr/bin/operguard"
    chmod 755 "$DEB/usr/bin/operguard"
    cp LICENSE README.md "$DEB/usr/share/doc/operguard/"
    sed "s/^Version: .*/Version: $VERSION/" packaging/linux/debian/control > "$DEB/DEBIAN/control"
    if [[ "$ARCH" == "aarch64" ]]; then
      sed -i 's/^Architecture: .*/Architecture: arm64/' "$DEB/DEBIAN/control"
      DEB_ARCH=arm64
    else
      DEB_ARCH=amd64
    fi
    dpkg-deb --build "$DEB" "$DIST/operguard_${VERSION}_${DEB_ARCH}.deb"
    echo "wrote $DIST/operguard-v$VERSION-linux-$ARCH.tar.gz"
    echo "wrote $DIST/operguard_${VERSION}_${DEB_ARCH}.deb"
    ;;
  Darwin)
    build_unix_bin
    STAGE="$DIST/macos-stage"
    rm -rf "$STAGE"
    APP="$STAGE/OperGuard.app"
    mkdir -p "$APP/Contents/MacOS" "$STAGE"
    cp target/release/operguard "$APP/Contents/MacOS/operguard"
    chmod +x "$APP/Contents/MacOS/operguard"
    sed "s/0.1.4/$VERSION/g" packaging/macos/Info.plist > "$APP/Contents/Info.plist"
    cp packaging/macos/install.sh "$STAGE/install.sh"
    cp README.md LICENSE "$STAGE/"
    chmod +x "$STAGE/install.sh"
    TAR="operguard-v$VERSION-macos-$ARCH.tar.gz"
    tar -C "$STAGE" -czf "$DIST/$TAR" OperGuard.app install.sh README.md LICENSE
    echo "wrote $DIST/$TAR"
    ;;
  MINGW*|MSYS*|CYGWIN*|Windows_NT)
    cargo build --release
    STAGE="$DIST/windows-stage"
    rm -rf "$STAGE"
    mkdir -p "$STAGE"
    if [[ -f target/release/operguard.exe ]]; then
      cp target/release/operguard.exe "$STAGE/"
    else
      cp target/x86_64-pc-windows-gnu/release/operguard.exe "$STAGE/"
    fi
    cp packaging/windows/install.ps1 README.md LICENSE "$STAGE/"
    ZIP="operguard-v$VERSION-windows-x64.zip"
    rm -f "$DIST/$ZIP"
    if command -v zip >/dev/null 2>&1; then
      (cd "$STAGE" && zip -q "$DIST/$ZIP" operguard.exe install.ps1 README.md LICENSE)
    else
      # Git Bash paths such as /d/a/... are not valid for Compress-Archive.
      win_path() {
        if command -v cygpath >/dev/null 2>&1; then
          cygpath -w "$1"
        else
          printf '%s' "$1"
        fi
      }
      powershell.exe -NoProfile -Command "Compress-Archive -Path '$(win_path "$STAGE/operguard.exe")','$(win_path "$STAGE/install.ps1")','$(win_path "$STAGE/README.md")','$(win_path "$STAGE/LICENSE")' -DestinationPath '$(win_path "$DIST/$ZIP")' -Force"
    fi
    echo "wrote $DIST/$ZIP"
    ;;
  *)
    echo "unsupported OS: $OS" >&2
    exit 1
    ;;
esac
