#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
VERSION=$(sed -n 's/^APP_VERSION = "\([^"]*\)"$/\1/p' "$ROOT/neon_antimalvare.py")
if [ -z "$VERSION" ]; then
    echo "Could not read APP_VERSION from neon_antimalvare.py" >&2
    exit 1
fi

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM
mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/bin" "$STAGE/usr/share/applications" "$STAGE/usr/share/neon-antimalvare-2k"
sed "s/@VERSION@/$VERSION/" "$ROOT/debian/control" > "$STAGE/DEBIAN/control"
install -m 755 "$ROOT/debian/launcher" "$STAGE/usr/bin/neon-antimalvare-2k"
install -m 644 "$ROOT/debian/neon-antimalvare-2k.desktop" "$STAGE/usr/share/applications/neon-antimalvare-2k.desktop"
install -m 644 "$ROOT/neon_antimalvare.py" "$STAGE/usr/share/neon-antimalvare-2k/neon_antimalvare.py"
dpkg-deb --build --root-owner-group "$STAGE" "$ROOT/neon-antimalvare-2k_${VERSION}_all.deb"
