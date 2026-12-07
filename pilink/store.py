"""Identity key and paired-device records, kept in ~/.config/pilink with mode 600."""
import json
import os
import socket
import time

from . import crypto
from .wire import b64d, b64e, clean_name


def config_dir():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "pilink")


def _write_private(path, data):
    # a unique temp name: the daemon and the Settings window may save at the same moment
    import tempfile
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", suffix=".tmp", dir=d)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


class Peer:
    __slots__ = ("id", "name", "id_pub", "dk", "fp", "paired_at")

    def __init__(self, id_pub, name, dk, fp, paired_at=None):
        self.id_pub = id_pub
        self.id = crypto.device_id(id_pub)
        self.name = clean_name(name, "PC")
        self.dk = dk
        self.fp = fp
        self.paired_at = paired_at or time.time()

    def to_json(self):
        return {"name": self.name, "id_pub": b64e(self.id_pub), "dk": b64e(self.dk),
                "fp": self.fp, "paired_at": self.paired_at}

    @classmethod
    def from_json(cls, obj):
        id_pub, dk = b64d(obj.get("id_pub"), 32), b64d(obj.get("dk"), 32)
        if not id_pub or not dk:
            return None
        return cls(id_pub, obj.get("name"), dk, str(obj.get("fp", "")), obj.get("paired_at"))


class Store:
    def __init__(self, path=None):
        self.dir = path or config_dir()
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self._id_path = os.path.join(self.dir, "identity.key")
        self._peers_path = os.path.join(self.dir, "peers.json")
        self._settings_path = os.path.join(self.dir, "settings.json")
        self.identity = self._load_identity()
        self.id_pub = crypto.pub_bytes(self.identity)
        self.id = crypto.device_id(self.id_pub)
        self.settings = self._load_json(self._settings_path, {})
        self.peers = {}
        for obj in self._load_json(self._peers_path, {}).get("peers", []):
            peer = Peer.from_json(obj) if isinstance(obj, dict) else None
            if peer:
                self.peers[peer.id] = peer

    @property
    def name(self):
        return clean_name(self.settings.get("name") or socket.gethostname(), "linux")

    def _load_identity(self):
        try:
            with open(self._id_path, "rb") as f:
                raw = f.read()
            if len(raw) == 32:
                return crypto.ed_from_bytes(raw)
        except FileNotFoundError:
            pass
        key = crypto.ed_generate()
        _write_private(self._id_path, crypto.ed_private_bytes(key))
        return key

    @staticmethod
    def _load_json(path, default):
        try:
            with open(path, "rb") as f:
                obj = json.load(f)
            return obj if isinstance(obj, dict) else default
        except (FileNotFoundError, ValueError):
            return default

    def reset_identity(self):
        self.peers = {}
        self.save_peers()
        try:
            os.unlink(self._id_path)
        except FileNotFoundError:
            pass
        self.identity = self._load_identity()
        self.id_pub = crypto.pub_bytes(self.identity)
        self.id = crypto.device_id(self.id_pub)

    def save_peers(self):
        data = {"version": 1, "peers": [p.to_json() for p in self.peers.values()]}
        _write_private(self._peers_path, json.dumps(data, indent=1).encode())

    def add_peer(self, peer):
        self.peers[peer.id] = peer
        self.save_peers()

    def remove_peer(self, peer_id):
        if self.peers.pop(peer_id, None) is None:
            return False
        self.save_peers()
        return True
