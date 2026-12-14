#!/usr/bin/env bash
# Build the release files for TuxDoctor:
#   dist/TuxDoctor-<version>-x86_64.AppImage
#   dist/tuxdoctor_<version>_amd64.deb
#
# Both contain the same self-contained PyInstaller bundle (see tuxdoctor.spec),
# so users need neither Python nor Qt installed.
#
# Needs: python3 3.10+, curl, mksquashfs (squashfs-tools), dpkg-deb (dpkg).
#   Arch/CachyOS:  sudo pacman -S --needed squashfs-tools dpkg
#   Debian/Ubuntu: sudo apt install squashfs-tools dpkg-dev
# Optional: objdump (binutils) sets the .deb glibc dependency.
#
# For the widest compatibility build with a portable Python (glibc 2.17-based):
#   uv python install 3.12
#   PYTHON="$(uv python find 3.12)" bash packaging/build-release.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-python3}"
VERSION="$("$PY" -c 'import re;print(re.search(r"^version = \"(.+)\"", open("pyproject.toml").read(), re.M)[1])')"
echo "==> Building TuxDoctor $VERSION"

rm -rf build/release
mkdir -p build/release dist
W="$PWD/build/release"

# ── 1. Freeze the app ───────────────────────────────────────────────────────
"$PY" -m venv "$W/venv"
"$W/venv/bin/pip" install -q --upgrade pip
"$W/venv/bin/pip" install -q "PySide6-Essentials>=6.5" pyinstaller
"$W/venv/bin/pyinstaller" --noconfirm --clean --distpath "$W/pyi" --workpath "$W/pyi-work" \
    packaging/tuxdoctor.spec
BUNDLE="$W/pyi/tuxdoctor"

install_shared_files() {  # $1 = .../usr
    install -Dm644 packaging/tuxdoctor.desktop "$1/share/applications/tuxdoctor.desktop"
    install -Dm644 packaging/io.github.cyb3rl00m.TuxDoctor.metainfo.xml \
        "$1/share/metainfo/io.github.cyb3rl00m.TuxDoctor.metainfo.xml"
    for s in 16 32 48 64 128 256 512; do
        install -Dm644 "packaging/icons/tuxdoctor-$s.png" "$1/share/icons/hicolor/${s}x${s}/apps/tuxdoctor.png"
    done
}

# ── 2. AppImage = official AppImage runtime + SquashFS of the AppDir ────────
APPDIR="$W/TuxDoctor.AppDir"
mkdir -p "$APPDIR/usr/lib"
cp -a "$BUNDLE" "$APPDIR/usr/lib/tuxdoctor"
install_shared_files "$APPDIR/usr"
cp packaging/tuxdoctor.desktop "$APPDIR/tuxdoctor.desktop"
cp packaging/icons/tuxdoctor-256.png "$APPDIR/tuxdoctor.png"
cp packaging/icons/tuxdoctor-256.png "$APPDIR/.DirIcon"
cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/lib/tuxdoctor/tuxdoctor" "$@"
EOF
chmod +x "$APPDIR/AppRun"

curl -fsSL -o "$W/runtime-x86_64" \
    https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-x86_64
mksquashfs "$APPDIR" "$W/app.squashfs" -root-owned -noappend -comp zstd -b 1M -quiet
APPIMAGE="dist/TuxDoctor-$VERSION-x86_64.AppImage"
cat "$W/runtime-x86_64" "$W/app.squashfs" > "$APPIMAGE"
chmod +x "$APPIMAGE"

# ── 3. .deb ─────────────────────────────────────────────────────────────────
DEB="$W/deb"
mkdir -p "$DEB/DEBIAN" "$DEB/opt" "$DEB/usr/bin" "$DEB/usr/share/doc/tuxdoctor"
cp -a "$BUNDLE" "$DEB/opt/tuxdoctor"
ln -s /opt/tuxdoctor/tuxdoctor "$DEB/usr/bin/tuxdoctor"
install_shared_files "$DEB/usr"
cp LICENSE "$DEB/usr/share/doc/tuxdoctor/copyright"
# PyInstaller copies some libraries from the build machine: depend on the newest glibc they need.
GLIBC_MIN="$(find "$BUNDLE" -type f -name '*.so*' -exec objdump -T {} + 2>/dev/null \
    | grep -o 'GLIBC_2\.[0-9]*' | sort -t. -k2 -n -u | tail -n1 | cut -d_ -f2 || true)"
GLIBC_MIN="${GLIBC_MIN:-2.34}"
cat > "$DEB/DEBIAN/control" <<EOF
Package: tuxdoctor
Version: $VERSION
Architecture: amd64
Maintainer: cyb3rl00m <https://github.com/cyb3rl00m/tux-doctor>
Installed-Size: $(du -sk "$DEB" | cut -f1)
Depends: libc6 (>= $GLIBC_MIN), libegl1, libgl1, libfontconfig1, libfreetype6, libxkbcommon0, libxkbcommon-x11-0, libdbus-1-3, libxcb-cursor0
Recommends: systemd
Section: admin
Priority: optional
Homepage: https://github.com/cyb3rl00m/tux-doctor
Description: Find crashes, freezes and errors on Linux, explained in plain words
 TuxDoctor reads the system journal, kernel messages, crash dumps, failed
 services and boot history, and explains each problem in plain language:
 what happened, where it came from, and what you can do about it.
 It is read-only and never changes your system.
EOF
DEBFILE="dist/tuxdoctor_${VERSION}_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$DEB" "$DEBFILE"

echo
echo "==> Done"
ls -lh "$APPIMAGE" "$DEBFILE"
sha256sum "$APPIMAGE" "$DEBFILE"
