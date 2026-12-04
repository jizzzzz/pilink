#!/bin/sh
# Removes PiLink for this user.
#   ./uninstall.sh           remove the program, keep keys and pairings (~/.config/pilink)
#   ./uninstall.sh --purge   also delete keys and pairings (paired PCs must pair again)
set -eu
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1
PREFIX="${XDG_DATA_HOME:-$HOME/.local/share}/pilink"
CONF="${XDG_CONFIG_HOME:-$HOME/.config}"

if systemctl --user cat pilink.service >/dev/null 2>&1; then
    systemctl --user disable --now pilink.service 2>/dev/null || true
    rm -f "$CONF/systemd/user/pilink.service"
    systemctl --user daemon-reload
fi
pkill -u "$(id -u)" -f 'python3 -m pilink daemon' 2>/dev/null || true
pkill -u "$(id -u)" -f 'python3 -m pilink tray' 2>/dev/null || true
rm -f "$CONF/autostart/pilink.desktop" "$HOME/.local/bin/pilink" \
      "${XDG_DATA_HOME:-$HOME/.local/share}/file-manager/actions/pilink-send.desktop" \
      "$CONF/autostart/pilink-tray.desktop" \
      "${XDG_DATA_HOME:-$HOME/.local/share}/applications/pilink.desktop" \
      "${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps/pilink.svg"
rm -rf "$PREFIX"
[ "$PURGE" = 1 ] && rm -rf "$CONF/pilink"

if [ -e /etc/udev/rules.d/60-pilink-uinput.rules ] || [ -e /etc/modules-load.d/pilink-uinput.conf ]; then
    echo "System files remain (remove with sudo if nothing else needs them):"
    echo "  /etc/udev/rules.d/60-pilink-uinput.rules  /etc/modules-load.d/pilink-uinput.conf"
fi
echo "PiLink removed.$( [ "$PURGE" = 1 ] && echo ' Keys and pairings deleted.' || echo ' Keys and pairings kept in ~/.config/pilink.')"
