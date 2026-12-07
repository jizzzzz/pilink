#!/bin/sh
# PiLink installer for Linux (Raspberry Pi OS, Debian/Ubuntu, Fedora, Arch, openSUSE, Alpine...).
#
#   ./install.sh              install for this user and start the receiver
#   ./install.sh --no-start   install only
#   ./install.sh --deps       also install missing packages (python3-cryptography, GTK bindings)
#
# Runs as your normal user. sudo is used only to install packages (--deps) and, if this user
# cannot already create virtual input devices, a udev rule for /dev/uinput.
set -eu

SRC=$(cd "$(dirname "$0")" && pwd)
PREFIX="${XDG_DATA_HOME:-$HOME/.local/share}/pilink"
BIN_DIR="$HOME/.local/bin"
BIN="$BIN_DIR/pilink"
START=1
DEPS=0

say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

for arg in "$@"; do
    case "$arg" in
        --no-start) START=0 ;;
        --deps) DEPS=1 ;;
        -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
        *) die "unknown option: $arg" ;;
    esac
done

[ "$(id -u)" -ne 0 ] || die "run as your normal user, not root (sudo is used only where needed)"
[ -f "$SRC/pilink/daemon.py" ] || die "run this from the PiLink folder (a git clone or unpacked bundle)"

as_root() {
    if command -v sudo >/dev/null 2>&1; then sudo "$@"
    else die "root needed for: $* (install sudo or run that command as root)"; fi
}

pkg_install() {   # $1 = what (crypto|gtk)
    if command -v apt-get >/dev/null 2>&1; then
        set -- "$1" apt-get install -y; [ "$1" = crypto ] && p=python3-cryptography || p=python3-gi
    elif command -v dnf >/dev/null 2>&1; then
        set -- "$1" dnf install -y; [ "$1" = crypto ] && p=python3-cryptography || p=python3-gobject
    elif command -v pacman >/dev/null 2>&1; then
        set -- "$1" pacman -S --needed --noconfirm; [ "$1" = crypto ] && p=python-cryptography || p=python-gobject
    elif command -v zypper >/dev/null 2>&1; then
        set -- "$1" zypper install -y; [ "$1" = crypto ] && p=python3-cryptography || p=python3-gobject-Gdk
    elif command -v apk >/dev/null 2>&1; then
        set -- "$1" apk add; [ "$1" = crypto ] && p=py3-cryptography || p=py3-gobject3
    else
        return 1
    fi
    shift
    if [ "$DEPS" = 1 ]; then
        say "Installing $p"
        as_root "$@" "$p"
    else
        echo "  install it with:  sudo $* $p   (or rerun with --deps)"
        return 1
    fi
}

# 1. Python and libraries -------------------------------------------------------------------
say "Checking Python"
command -v python3 >/dev/null 2>&1 || die "python3 is not installed"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || die "Python 3.8 or newer is needed"
if ! python3 -c 'import cryptography.hazmat.primitives.ciphers.aead' 2>/dev/null; then
    warn "the Python 'cryptography' package is missing"
    pkg_install crypto || die "install python3-cryptography, then run this again"
    python3 -c 'import cryptography.hazmat.primitives.ciphers.aead' 2>/dev/null || die "cryptography still missing"
fi
if ! python3 -c 'import gi; gi.require_version("Gtk", "3.0")' 2>/dev/null; then
    warn "no GTK 3 bindings for Python: the pairing window is unavailable (use 'pilink pair' in a terminal)"
    pkg_install gtk || true
fi

# 2. Files -----------------------------------------------------------------------------------
say "Installing to $PREFIX"
mkdir -p "$PREFIX" "$BIN_DIR"
rm -rf "$PREFIX/pilink.new"
cp -R "$SRC/pilink" "$PREFIX/pilink.new"
find "$PREFIX/pilink.new" -name __pycache__ -prune -exec rm -rf {} +
rm -rf "$PREFIX/pilink"
mv "$PREFIX/pilink.new" "$PREFIX/pilink"
cat > "$BIN" <<EOF
#!/bin/sh
PYTHONPATH="$PREFIX\${PYTHONPATH:+:\$PYTHONPATH}" exec python3 -m pilink "\$@"
EOF
chmod 755 "$BIN"
"$BIN" --version >/dev/null || die "the installed command does not run"

# 3. Virtual input device access -------------------------------------------------------------
say "Checking /dev/uinput"
if [ ! -e /dev/uinput ]; then
    as_root modprobe uinput || true
fi
if [ -w /dev/uinput ]; then
    echo "  ok: this user can create virtual input devices"
else
    say "Installing a udev rule so this user can create virtual input devices (needs sudo)"
    as_root install -m 0644 "$SRC/packaging/60-pilink-uinput.rules" /etc/udev/rules.d/60-pilink-uinput.rules
    if [ ! -d /sys/module/uinput ] || ! grep -qs '^uinput' /etc/modules-load.d/*.conf; then
        echo uinput | as_root tee /etc/modules-load.d/pilink-uinput.conf >/dev/null
        as_root modprobe uinput || true
    fi
    as_root udevadm control --reload-rules || true
    as_root udevadm trigger --name-match=uinput 2>/dev/null || as_root udevadm trigger || true
    if ! [ -w /dev/uinput ]; then
        id -nG | grep -qw input || as_root usermod -aG input "$(id -un)" || true
        warn "log out and back in (or reboot) so the new /dev/uinput permission applies"
    fi
fi

# 4. Autostart -------------------------------------------------------------------------------
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
if systemctl --user show-environment >/dev/null 2>&1; then
    say "Installing the systemd user service"
    mkdir -p "$UNIT_DIR"
    sed "s|@BIN@|$BIN|" "$SRC/packaging/pilink.service" > "$UNIT_DIR/pilink.service"
    # a desktop autostart left from an install without systemd would start a second daemon
    rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/autostart/pilink.desktop"
    # the pairing window needs the desktop session's display variables
    if [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
        systemctl --user import-environment WAYLAND_DISPLAY DISPLAY XAUTHORITY 2>/dev/null || true
    fi
    systemctl --user daemon-reload
    if [ "$START" = 1 ]; then
        systemctl --user enable pilink.service >/dev/null 2>&1
        systemctl --user restart pilink.service
        sleep 1
        systemctl --user is-active --quiet pilink.service || warn "service did not start: journalctl --user-unit pilink"
    else
        echo "  start it later with:  systemctl --user enable --now pilink"
    fi
else
    say "No systemd user session: using desktop autostart"
    mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
    sed "s|@BIN@|$BIN|" "$SRC/packaging/pilink.desktop" > "${XDG_CONFIG_HOME:-$HOME/.config}/autostart/pilink.desktop"
    if [ "$START" = 1 ]; then
        nohup "$BIN" daemon >/dev/null 2>&1 &
    fi
fi

# 5. "Send to PC" in file managers that read file-manager actions (PCManFM, Caja)
ACT_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/file-manager/actions"
mkdir -p "$ACT_DIR"
sed "s|@BIN@|$BIN|" "$SRC/packaging/pilink-send.desktop" > "$ACT_DIR/pilink-send.desktop"

# 6. Tray icon (started at login on any desktop with a system tray) and app-menu entry ---------
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
AUTO="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
mkdir -p "$DATA/applications" "$DATA/icons/hicolor/scalable/apps" "$AUTO"
cp "$SRC/pilink/icons/pilink.svg" "$DATA/icons/hicolor/scalable/apps/pilink.svg"
sed "s|@BIN@|$BIN|" "$SRC/packaging/pilink-app.desktop" > "$DATA/applications/pilink.desktop"
# keep "tray icon at login: off" (Settings stores it as Hidden=true in this file)
TRAY_HIDDEN=0
grep -qx 'Hidden=true' "$AUTO/pilink-tray.desktop" 2>/dev/null && TRAY_HIDDEN=1
sed "s|@BIN@|$BIN|" "$SRC/packaging/pilink-tray.desktop" > "$AUTO/pilink-tray.desktop"
[ "$TRAY_HIDDEN" = 1 ] && echo 'Hidden=true' >> "$AUTO/pilink-tray.desktop"
command -v gtk-update-icon-cache >/dev/null 2>&1 && \
    gtk-update-icon-cache -q -t "$DATA/icons/hicolor" 2>/dev/null || true
command -v update-desktop-database >/dev/null 2>&1 && \
    update-desktop-database -q "$DATA/applications" 2>/dev/null || true
say "Added PiLink to the app menu and the system tray"
if [ "$START" = 1 ] && [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
    # a running tray keeps the old code (a second copy would only hand over to it): replace it
    pkill -u "$(id -u)" -f -- '-m pilink tray' 2>/dev/null && sleep 0.5
    [ "$TRAY_HIDDEN" = 1 ] || nohup "$BIN" tray >/dev/null 2>&1 &
fi

# 7. Hints -----------------------------------------------------------------------------------
if command -v ufw >/dev/null 2>&1 || command -v firewall-cmd >/dev/null 2>&1; then
    echo "  If a firewall is on, allow port 4260 (UDP and TCP):"
    echo "    sudo ufw allow 4260      or"
    echo "    sudo firewall-cmd --permanent --add-port=4260/udp --add-port=4260/tcp && sudo firewall-cmd --reload"
fi
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) warn "$BIN_DIR is not in your PATH; add it, or run $BIN" ;;
esac

say "Done."
echo "  Pair a PC: on the PC choose Find devices > Pair. Pairing stays open until the first PC is"
echo "  paired; later run 'pilink pair'. Check with 'pilink status'."
