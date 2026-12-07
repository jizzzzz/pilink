"""PiLink settings: ~/.config/pilink/settings.json (mode 600).

    {
      "version": 1,
      "peers":  {"<device id hex>": {"input": true, "clipboard": true, "files_in": true,
                                     "files_out": true, "gestures": true, "commands": true}},
      "button": {"enabled": true, "gpio": 17},          # Raspberry Pi push button (tray process)
      "download_dir": "",                               # "" = ~/Downloads/PiLink
      "lock": {"salt": "...", "hash": "...", "n": 16384, "r": 8, "p": 1}   # absent = unlocked
    }

Read by the daemon (permissions, lock, download folder), the tray (button) and the Settings
window. Each reader re-checks the file's mtime at most once a second, so a change applies
without restarting anything.

The lock (a scrypt password hash) guards the Settings window and the daemon's pair / remove /
reset commands. It stops changes made from this desktop by people who do not know the
password; it is not a defence against someone with a shell on this user account, who can
edit the file directly.
"""
import base64
import copy
import hashlib
import hmac
import json
import os
import sys
import time

from .store import _write_private, config_dir

PERMS = ("input", "clipboard", "files_in", "files_out", "gestures", "commands")
PERM_LABELS = {
    "input": "Use its keyboard and mouse here",
    "clipboard": "Share the clipboard",
    "files_in": "Send files to this computer",
    "files_out": "Receive files from this computer",
    "gestures": "Touchpad gestures",
    "commands": "Gestures that run commands (e.g. monitor switching)",
}
DEFAULTS = {"version": 1, "peers": {}, "button": {"enabled": True, "gpio": 17}, "download_dir": ""}
SCRYPT = {"n": 1 << 14, "r": 8, "p": 1}


def settings_path():
    return os.path.join(config_dir(), "settings.json")


class Settings:
    def __init__(self, path=None):
        self.path = path or settings_path()
        self._mtime = -1.0
        self._checked = 0.0
        self.broken = False       # settings.json exists but cannot be parsed
        self._ever_good = False
        self.data = copy.deepcopy(DEFAULTS)
        self.reload(force=True)

    # -- reading ---------------------------------------------------------------------------
    def reload(self, force=False):
        now = time.monotonic()
        if not force and now - self._checked < 1.0:
            return self.data
        self._checked = now
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            mtime = None
        if mtime == self._mtime and not force:
            return self.data
        data = copy.deepcopy(DEFAULTS)
        if mtime is not None:
            try:
                with open(self.path) as f:
                    raw = json.load(f)
                if not isinstance(raw, dict):
                    raise ValueError("not a JSON object")
                if isinstance(raw, dict):
                    for k in ("peers", "button"):
                        if isinstance(raw.get(k), dict):
                            data[k].update(raw[k])
                    if isinstance(raw.get("download_dir"), str):
                        data["download_dir"] = raw["download_dir"]
                    if isinstance(raw.get("lock"), dict):
                        data["lock"] = raw["lock"]
            except (OSError, ValueError, RecursionError) as e:
                # Keep the last good settings (lock and per-PC restrictions included) rather than
                # falling back to "everything allowed"; setters refuse to save over the file.
                if not self.broken:
                    sys.stderr.write("PiLink: cannot read %s (%s); keeping previous settings\n"
                                     % (self.path, e))
                self.broken = True
                self._mtime = mtime
                return self.data
        self._mtime = mtime
        self.broken = False
        self._ever_good = True
        self.data = data
        return data

    def allowed(self, peer_id, perm):
        """peer_id: bytes or hex. Everything is allowed until switched off for that PC."""
        key = peer_id.hex() if isinstance(peer_id, (bytes, bytearray)) else str(peer_id)
        entry = self.reload()["peers"].get(key)
        if not isinstance(entry, dict):
            return True
        return entry.get(perm, True) is not False

    def perms(self, peer_id):
        key = peer_id.hex() if isinstance(peer_id, (bytes, bytearray)) else str(peer_id)
        entry = self.reload()["peers"].get(key) or {}
        return {p: entry.get(p, True) is not False for p in PERMS}

    def button(self):
        b = self.reload()["button"]
        try:
            gpio = int(b.get("gpio", 17))
        except (TypeError, ValueError):
            gpio = 17
        return bool(b.get("enabled", True)), gpio

    def download_dir(self):
        d = self.reload().get("download_dir") or ""
        return os.path.expanduser(d) if d else ""

    @property
    def locked(self):
        lock = self.reload().get("lock")
        if self.broken and not self._ever_good:
            return True           # unreadable since start: fail closed until it is fixed
        return isinstance(lock, dict) and bool(lock.get("hash"))

    def check_password(self, password):
        lock = self.reload().get("lock")
        if not (isinstance(lock, dict) and lock.get("hash")):
            return True
        if not isinstance(password, str) or not password:
            return False
        try:
            salt = base64.b64decode(lock["salt"])
            want = base64.b64decode(lock["hash"])
            got = hashlib.scrypt(password.encode(), salt=salt, n=int(lock.get("n", SCRYPT["n"])),
                                 r=int(lock.get("r", 8)), p=int(lock.get("p", 1)), dklen=len(want),
                                 maxmem=64 * 1024 * 1024)
        except (KeyError, ValueError, TypeError):
            return False
        return hmac.compare_digest(got, want)

    # -- writing ---------------------------------------------------------------------------
    def save(self, data=None):
        data = data if data is not None else self.data
        if self.broken:
            raise ValueError("%s cannot be read; fix or delete it before changing settings" % self.path)
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        _write_private(self.path, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode())
        self.reload(force=True)

    def set_perm(self, peer_id, perm, value):
        if perm not in PERMS:
            raise ValueError("unknown permission %r" % perm)
        key = peer_id.hex() if isinstance(peer_id, (bytes, bytearray)) else str(peer_id)
        data = copy.deepcopy(self.reload(force=True))
        data["peers"].setdefault(key, {})[perm] = bool(value)
        self.save(data)

    def forget_peer(self, peer_id):
        key = peer_id.hex() if isinstance(peer_id, (bytes, bytearray)) else str(peer_id)
        data = copy.deepcopy(self.reload(force=True))
        if data["peers"].pop(key, None) is not None:
            self.save(data)

    def set_button(self, enabled=None, gpio=None):
        data = copy.deepcopy(self.reload(force=True))
        if enabled is not None:
            data["button"]["enabled"] = bool(enabled)
        if gpio is not None:
            data["button"]["gpio"] = int(gpio)
        self.save(data)

    def set_download_dir(self, path):
        data = copy.deepcopy(self.reload(force=True))
        data["download_dir"] = path or ""
        self.save(data)

    def set_password(self, password):
        """A new password, or None / "" to remove the lock."""
        data = copy.deepcopy(self.reload(force=True))
        if not password:
            data.pop("lock", None)
        else:
            salt = os.urandom(16)
            h = hashlib.scrypt(password.encode(), salt=salt, dklen=32, maxmem=64 * 1024 * 1024, **SCRYPT)
            data["lock"] = dict(SCRYPT, salt=base64.b64encode(salt).decode(), hash=base64.b64encode(h).decode())
        self.save(data)


# -- Raspberry Pi header ------------------------------------------------------------------------
# BCM GPIO -> physical pin on the 40-pin header (GPIO 0/1 are the HAT ID EEPROM: not offered)
HEADER_PIN = {2: 3, 3: 5, 4: 7, 17: 11, 27: 13, 22: 15, 10: 19, 9: 21, 11: 23, 5: 29, 6: 31,
              13: 33, 19: 35, 26: 37, 14: 8, 15: 10, 18: 12, 23: 16, 24: 18, 25: 22, 8: 24,
              7: 26, 12: 32, 16: 36, 20: 38, 21: 40}
GROUND_PINS = (6, 9, 14, 20, 25, 30, 34, 39)
PI_CHIPS = ("pinctrl-rp1", "pinctrl-bcm2711", "pinctrl-bcm2835", "pinctrl-bcm2712")


def is_raspberry_pi():
    try:
        with open("/proc/device-tree/model", "rb") as f:
            return b"Raspberry Pi" in f.read()
    except OSError:
        return False


def nearest_ground(pin):
    return min(GROUND_PINS, key=lambda g: (abs(g - pin), g))
