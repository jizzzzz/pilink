"""Touchpad gestures from the PC, mapped to local actions.

The PC only sends a gesture name (e.g. "swipe3_up"); what it does is decided here, from
~/.config/pilink/gestures.json, so a PC can never make this machine run arbitrary commands.

Action forms:
    {"keys": ["LEFTALT", "TAB"]}       press in order, release in reverse
    {"click": "middle"}                left | right | middle
    {"zoom": 1}                        Ctrl + wheel (1 in, -1 out)
    {"run": ["/path/cmd", "arg"]}      start a program (only from this local file)
    add "anytime": true to allow it while sharing is off (e.g. monitor switching)
"""
import json
import logging
import os
import re
import subprocess

from .store import config_dir

log = logging.getLogger("pilink.gestures")

DEFAULTS = {
    "swipe3_left": {"keys": ["LEFTALT", "LEFTSHIFT", "TAB"]},
    "swipe3_right": {"keys": ["LEFTALT", "TAB"]},
    "swipe4_left": {"keys": ["LEFTMETA", "LEFT"]},
    "swipe4_right": {"keys": ["LEFTMETA", "RIGHT"]},
    "swipe4_up": {"keys": ["LEFTMETA", "UP"]},
    "swipe4_down": {"keys": ["LEFTMETA", "DOWN"]},
    "tap3": {"click": "middle"},
    "pinch_out": {"zoom": 1},
    "pinch_in": {"zoom": -1},
}

KEYS = {"ESC": 1, "TAB": 15, "ENTER": 28, "SPACE": 57, "BACKSPACE": 14, "DELETE": 111,
        "LEFTCTRL": 29, "RIGHTCTRL": 97, "LEFTSHIFT": 42, "RIGHTSHIFT": 54, "LEFTALT": 56,
        "RIGHTALT": 100, "LEFTMETA": 125, "RIGHTMETA": 126, "UP": 103, "DOWN": 108, "LEFT": 105,
        "RIGHT": 106, "HOME": 102, "END": 107, "PAGEUP": 104, "PAGEDOWN": 109}
KEYS.update({"F%d" % i: 58 + i for i in range(1, 11)})
KEYS.update({"F11": 87, "F12": 88})
KEYS.update({"F%d" % i: 170 + i for i in range(13, 25)})
KEYS.update({chr(c): code for c, code in zip(range(ord("A"), ord("Z") + 1),
            (30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44))})
NAME_RE = re.compile(r"^[a-z0-9_]{1,24}$")


def key_code(k):
    if isinstance(k, int) and 1 <= k <= 255:
        return k
    return KEYS.get(str(k).upper().removeprefix("KEY_"))


class Gestures:
    def __init__(self, path=None):
        self.path = path or os.path.join(config_dir(), "gestures.json")
        self._mtime = None
        self.map = dict(DEFAULTS)

    def _load(self):
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            self.map, self._mtime = dict(DEFAULTS), None
            return
        if mtime == self._mtime:
            return
        self._mtime = mtime
        self.map = dict(DEFAULTS)
        try:
            with open(self.path) as f:
                user = json.load(f)
            if isinstance(user, dict):
                for name, act in user.items():
                    if NAME_RE.match(name) and (act is None or isinstance(act, dict)):
                        self.map[name] = act
        except (OSError, ValueError) as e:
            log.warning("ignoring %s: %s", self.path, e)

    def action(self, name, sharing):
        """The action for a gesture name, or None if unknown / not allowed right now."""
        if not isinstance(name, str) or not NAME_RE.match(name):
            return None
        self._load()
        act = self.map.get(name)
        if not act or (not sharing and not act.get("anytime")):
            return None
        return act

    @staticmethod
    def run(act):
        argv = act.get("run")
        if not (isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv)):
            return False
        from .desktop import ensure_wayland_env
        ensure_wayland_env()                  # gesture programs are GUI apps
        try:
            subprocess.Popen([os.path.expanduser(argv[0])] + argv[1:], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            return True
        except OSError as e:
            log.warning("gesture command failed: %s", e)
            return False
