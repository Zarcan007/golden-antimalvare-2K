#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
VERSION=$(sed -n 's/^APP_VERSION = "\([^"]*\)"$/\1/p' "$ROOT/golden_antimalvare.py")
if [ -z "$VERSION" ]; then
    echo "Could not read APP_VERSION from golden_antimalvare.py" >&2
    exit 1
fi

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM
mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/bin" "$STAGE/usr/share/applications" "$STAGE/usr/share/golden-antimalvare-2k"
sed "s/@VERSION@/$VERSION/" "$ROOT/debian/control" > "$STAGE/DEBIAN/control"
install -m 755 "$ROOT/debian/launcher" "$STAGE/usr/bin/golden-antimalvare-2k"
install -m 644 "$ROOT/debian/golden-antimalvare-2k.desktop" "$STAGE/usr/share/applications/golden-antimalvare-2k.desktop"
install -m 644 "$ROOT/golden_antimalvare.py" "$STAGE/usr/share/golden-antimalvare-2k/golden_antimalvare.py"
dpkg-deb --build --root-owner-group "$STAGE" "$ROOT/golden-antimalvare-2k_${VERSION}_all.deb"
