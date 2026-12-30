#!/bin/sh
# Builds dist/pilink_<version>_all.deb. Needs only dpkg-deb (package "dpkg"); no root.
#   packaging/build-deb.sh
set -eu
umask 022
SRC=$(cd "$(dirname "$0")/.." && pwd)
VERSION=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$SRC/pilink/__init__.py")
[ -n "$VERSION" ] || { echo "no version in pilink/__init__.py" >&2; exit 1; }
OUT="$SRC/dist"
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
chmod 755 "$ROOT"

# put MODE SRC DEST: copies a file, with @BIN@ replaced by the installed command
put() {
    mkdir -p "$ROOT/$(dirname "$3")"
    sed 's|@BIN@|/usr/bin/pilink|g' "$2" > "$ROOT/$3"
    chmod "$1" "$ROOT/$3"
}

for f in "$SRC"/pilink/*.py; do put 644 "$f" "usr/lib/pilink/pilink/${f##*/}"; done
for f in "$SRC"/pilink/icons/*.svg; do put 644 "$f" "usr/lib/pilink/pilink/icons/${f##*/}"; done
P="$SRC/packaging"
put 644 "$P/pilink.service"          usr/lib/systemd/user/pilink.service
put 644 "$P/60-pilink-uinput.rules"  usr/lib/udev/rules.d/60-pilink-uinput.rules
put 644 "$P/pilink-app.desktop"      usr/share/applications/pilink.desktop
put 644 "$P/pilink-send.desktop"     usr/share/file-manager/actions/pilink-send.desktop
put 644 "$P/pilink-tray.desktop"     etc/xdg/autostart/pilink-tray.desktop
put 644 "$SRC/pilink/icons/pilink.svg" usr/share/icons/hicolor/scalable/apps/pilink.svg
mkdir -p "$ROOT/usr/lib/modules-load.d" "$ROOT/usr/bin" "$ROOT/usr/share/doc/pilink" "$ROOT/DEBIAN"
echo uinput > "$ROOT/usr/lib/modules-load.d/pilink.conf"

cat > "$ROOT/usr/bin/pilink" <<'PY'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/lib/pilink")
from pilink.cli import main
sys.exit(main())
PY
chmod 755 "$ROOT/usr/bin/pilink"

DOC="$ROOT/usr/share/doc/pilink"
{
    echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
    echo "Upstream-Name: PiLink"
    echo "Source: https://github.com/jizzzzz/pilink"
    echo
    echo "Files: *"
    sed -n 's/^Copyright (c) /Copyright: /p' "$SRC/LICENSE"
    echo "License: Expat"
    sed -n '/^Permission is hereby/,$p' "$SRC/LICENSE" | sed 's/^$/./; s/^/ /'
} > "$DOC/copyright"
EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$SRC" log -1 --format=%ct 2>/dev/null || date +%s)}
export SOURCE_DATE_EPOCH="$EPOCH"
MAINT="jizzzzz <134492440+jizzzzz@users.noreply.github.com>"
printf 'pilink (%s) stable; urgency=medium\n\n  * Release %s: https://github.com/jizzzzz/pilink/releases\n\n -- %s  %s\n' \
    "$VERSION" "$VERSION" "$MAINT" "$(LC_ALL=C date -u -R -d "@$EPOCH")" | gzip -9n > "$DOC/changelog.gz"
chmod 644 "$DOC"/*

echo /etc/xdg/autostart/pilink-tray.desktop > "$ROOT/DEBIAN/conffiles"
cat > "$ROOT/DEBIAN/control" <<EOC
Package: pilink
Version: $VERSION
Architecture: all
Section: net
Priority: optional
Maintainer: $MAINT
Installed-Size: $(du -sk --apparent-size "$ROOT/usr" | cut -f1)
Depends: python3 (>= 3.8), python3-cryptography
Recommends: python3-gi, gir1.2-gtk-3.0, wl-clipboard
Suggests: xclip
Homepage: https://github.com/jizzzzz/pilink
Description: use a PC's keyboard and mouse on this computer
 PiLink receives keyboard, mouse, clipboard text and files from a paired PC
 over one encrypted connection on the local network. Input is injected through
 /dev/uinput, so it works on Wayland, X11 and the console.
 .
 The Windows sender is Pi Remote: https://github.com/jizzzzz/PiRemote
EOC

cat > "$ROOT/DEBIAN/postinst" <<'EOC'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    if [ -d /run/udev ]; then
        modprobe uinput 2>/dev/null || true
        udevadm control --reload-rules || true
        udevadm trigger --name-match=uinput || true
    fi
    if [ -z "$2" ]; then
        echo "PiLink: start it as your normal user with: systemctl --user enable --now pilink"
    fi
fi
EOC
cat > "$ROOT/DEBIAN/prerm" <<'EOC'
#!/bin/sh
set -e
# bytecode written if root ever ran the command; dpkg does not know about it
rm -rf /usr/lib/pilink/pilink/__pycache__
EOC
chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm"

mkdir -p "$OUT"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT/pilink_${VERSION}_all.deb"
