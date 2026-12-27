"""File transfer bookkeeping: offers to the PC ("Send to PC") and files received from it."""
import json
import os
import re
import secrets
import subprocess
import time

OFFER_TTL = 24 * 3600
MAX_OFFERS = 64
NAME_BYTES = 200          # Linux allows 255 bytes per name; leaves room for " (n)" and ".part"


def state_dir():
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    path = os.path.join(base, "pilink")
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def download_dir():
    path = None
    try:
        out = subprocess.run(["xdg-user-dir", "DOWNLOAD"], capture_output=True, text=True, timeout=2).stdout.strip()
        if out and out != os.path.expanduser("~"):
            path = out
    except (OSError, subprocess.SubprocessError):
        pass
    path = os.path.join(path or os.path.expanduser("~/Downloads"), "PiLink")
    os.makedirs(path, exist_ok=True)
    return path


def safe_name(name):
    """A plain file name: no directories, control characters or leading dots, short enough to save.

    The limit is in UTF-8 bytes, not characters: 90 Chinese characters are already 270 bytes. A
    long name loses the end of its stem, never its extension."""
    name = os.path.basename(str(name).replace("\\", "/"))
    name = re.sub(r"[\x00-\x1f\x7f/]", "", name).strip().lstrip(".")
    name = name.encode("utf-8", "ignore").decode("utf-8")       # no lone surrogates
    stem, ext = os.path.splitext(name)
    if len(ext) > 20:                      # not a real extension, just a dot in a long name
        stem, ext = name, ""
    room = NAME_BYTES - len(ext.encode("utf-8"))
    stem = stem.encode("utf-8")[:room].decode("utf-8", "ignore")   # never half a character
    return stem + ext if stem else "file" + ext


def unique_path(directory, name):
    base, ext = os.path.splitext(name)
    path, n = os.path.join(directory, name), 1
    while os.path.exists(path):
        path = os.path.join(directory, "%s (%d)%s" % (base, n, ext))
        n += 1
    return path


class Offers:
    """Files offered to the PC. Persisted so they survive a restart of the receiver."""

    def __init__(self, path=None):
        self.path = path or os.path.join(state_dir(), "offers.json")
        self.items = {}
        try:
            with open(self.path) as f:
                for o in json.load(f):
                    if isinstance(o, dict) and isinstance(o.get("id"), str):
                        self.items[o["id"]] = o
        except (OSError, ValueError):
            pass
        self.prune()

    def save(self):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(list(self.items.values()), f)
        os.replace(tmp, self.path)

    def add(self, path):
        path = os.path.abspath(path)
        if not os.path.isfile(path) or not os.access(path, os.R_OK):
            raise ValueError("not a readable file: %s" % path)
        if len(self.items) >= MAX_OFFERS:
            raise ValueError("too many files waiting")
        o = {"id": secrets.token_hex(16), "path": path, "name": safe_name(os.path.basename(path)),
             "size": os.path.getsize(path), "created": time.time()}
        self.items[o["id"]] = o
        self.save()
        return o

    def valid(self, oid):
        """The offer, if its file still exists unchanged; otherwise None (and it is dropped)."""
        o = self.items.get(oid)
        if not o:
            return None
        try:
            if os.path.getsize(o["path"]) == o["size"] and time.time() - o["created"] < OFFER_TTL:
                return o
        except OSError:
            pass
        self.remove(oid)
        return None

    def remove(self, oid):
        if self.items.pop(oid, None) is not None:
            self.save()

    def prune(self):
        for oid in list(self.items):
            self.valid(oid)
