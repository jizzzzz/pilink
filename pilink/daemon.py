"""PiLink receiver daemon (Linux side).

One UDP socket (port 4260, IPv6 dual-stack so it also gets IPv4 broadcasts), one Unix control
socket for the local CLI / UI, asyncio only: no threads, no polling while nothing is connected.
"""
import asyncio
import json
import logging
import math
import os
import secrets
import signal
import socket
import subprocess
import sys
import time

from . import crypto, screen, transfers, wire
from .desktop import CLIP_MAX, Clipboard, notify
from .gestures import Gestures
from .settings import Settings
from .injector import Injector, LogSink, UinputSink
from .stream import CHUNK, StreamError, server_handshake
from .store import Peer, Store
from .wire import b64d, b64e, clean_name, pack_json

log = logging.getLogger("pilink")

PORT = 4260
PAIR_WINDOW = 120          # s the window stays open after `pilink pair`
PAIR_TIMEOUT = 120         # s from pair_hello to completion
PAIR_MAX_FAILS = 3
PAIR_LOCK = 60
PAIR_RETRY, PAIR_TRIES = 1.0, 5
PAIR_DONE_LINGER = 15      # s a finished pairing still answers retransmissions
CTRL_RETRY, CTRL_TRIES = 0.5, 10
SESSION_IDLE = 10          # s without any packet: session dead (PC pings every 2 s)
SESSION_GRACE = 10         # s an older session keeps working after a rekey
PENDING_MAX_AGE = 10
INPUT_SILENCE = 3
SHARE_REQUEST_TIMEOUT = 60
SHARE_LOST_OFF = 30
SCREEN_CACHE = 30
CLIP_INLINE = 700          # bytes of UTF-8 sent inside a control message; more goes by stream
OFFER_REPEAT = 30          # s between repeated file offers
MAX_STREAMS = 4
MAX_HANDSHAKES = 16          # TCP connections not yet authenticated (any LAN host)
MAX_HANDSHAKES_PER_IP = 2
FREE_SPACE_MARGIN = 100 * 1024 * 1024


def runtime_socket_path():
    base = os.environ.get("XDG_RUNTIME_DIR") or "/tmp/pilink-%d" % os.getuid()
    os.makedirs(base, mode=0o700, exist_ok=True)
    return os.path.join(base, "pilink.sock")


class RateLimit:
    """Token bucket per key."""

    def __init__(self, rate, burst):
        self.rate, self.burst, self.b = rate, burst, {}

    def allow(self, key):
        now = time.monotonic()
        tokens, last = self.b.get(key, (self.burst, now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        if len(self.b) > 256:
            self.b.clear()
        if tokens < 1:
            self.b[key] = (tokens, now)
            return False
        self.b[key] = (tokens - 1, now)
        return True


class Sess:
    __slots__ = ("peer", "c", "addr", "created", "last_rx", "live", "retire_at")

    def __init__(self, peer, c, addr):
        self.peer, self.c, self.addr = peer, c, addr
        self.created = self.last_rx = time.monotonic()
        self.live = False
        self.retire_at = math.inf


class Pairing:
    def __init__(self, pid, addr, name, commit):
        self.pid, self.addr, self.name, self.commit = pid, addr, name, commit
        self.eph = crypto.x_generate()
        self.eph_pub = crypto.pub_bytes(self.eph)
        self.rand = secrets.token_bytes(16)
        self.code = "%04d" % secrets.randbelow(10000)
        self.started = time.monotonic()
        self.stage = "code"        # code -> verify -> confirm -> done
        self.revealed = False
        self.pc_id_pub = self.T = self.k_confirm = self.dk = self.fp = None
        self.keys_msg = self.proof_ok_msg = None
        self.local_ok = self.peer_ok = False
        self.done_at = None
        self.retx = None

    def ui(self):
        d = {"stage": self.stage, "name": self.name, "code": self.code}
        if self.stage in ("confirm", "done"):
            d["fp"] = self.fp
            d["local_ok"] = self.local_ok
        return d


class Daemon:
    def __init__(self, store, port=PORT, host="::", dry_run=False, launch_ui=True, sock_path=None,
                 sink_factory=None, offers_path=None, download_dir=None, clipboard=None, flag_path=None):
        self.store = store
        self.offers = transfers.Offers(offers_path)
        self.gestures = Gestures(os.path.join(store.dir, "gestures.json"))
        self.settings = Settings(os.path.join(store.dir, "settings.json"))
        self.clip = clipboard or Clipboard(self._on_local_clip)
        self.clip_seq = 0
        self.clip_offer = None          # (cid, text) last local copy, for the PC to pull
        self._download_dir = download_dir
        self.streams = 0
        self.seq_mark = {}                 # peer -> (boot, last key seq applied) between shares
        self.handshaking = {}              # ip -> connections still in the handshake
        self._disc_src = RateLimit(5, 10)
        self._last_offer_round = 0.0
        self._clip_retry = 0.0
        self._stream_rate = RateLimit(5, 10)
        self.sink_factory = sink_factory or (LogSink if dry_run else UinputSink)
        self.port, self.host = port, host
        self.dry_run = dry_run
        self.launch_ui = launch_ui
        self.sock_path = sock_path or runtime_socket_path()
        self._flag = flag_path or os.path.join(os.path.dirname(self.sock_path), "pilink.sharing")
        self.loop = None
        self.transport = None
        self.sessions = {}
        self.current = {}
        self.peer_info = {}
        self.hs_cache = {}
        self.ctrl_next = {}
        self.ctrl_pending = {}
        self.ctrl_seen = {}
        self.pairing = None
        self.pair_open_until = 0.0
        self.pair_fails = 0
        self.pair_locked_until = 0.0
        self.share = "off"
        self.share_peer = None
        self.share_since = 0.0
        self.share_lost_since = None
        self.injector = None
        self.last_input = 0.0
        self.silence_released = True
        self.watchers = set()
        self.ui_proc = None
        self._tick = None
        self._screen = (0.0, None)
        self._disc_rate = RateLimit(20, 40)
        self._hs_rate = RateLimit(5, 10)
        self._log_rate = RateLimit(1 / 60, 3)
        self._stopping = None
        self.boot = b64e(secrets.token_bytes(8))   # new on every daemon start; the PC resets its dedupe

    # ------------------------------------------------------------------ setup

    def _make_socket(self):
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            s.bind((self.host, self.port))
        except OSError:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("0.0.0.0" if self.host == "::" else self.host, self.port))
        s.setblocking(False)
        return s

    def _make_tcp_socket(self):
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.host, self.port))
        except OSError:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0" if self.host == "::" else self.host, self.port))
        s.listen(8)
        s.setblocking(False)
        return s

    async def start(self):
        self.loop = asyncio.get_running_loop()
        sock = self._make_socket()
        self.port = sock.getsockname()[1]
        self.transport, _ = await self.loop.create_datagram_endpoint(lambda: _Proto(self), sock=sock)
        self.tcp_server = await asyncio.start_server(self._stream_client, sock=self._make_tcp_socket())
        await self._start_control()
        self._set_flag(False)
        log.info("PiLink %s (%s) listening on UDP %d%s", self.store.name, self.store.id.hex()[:8],
                 self.port, " [dry-run]" if self.dry_run else "")
        if not self.store.peers:
            log.info("no paired PC yet: pairing is open")

    async def _start_control(self):
        path = self.sock_path
        if os.path.exists(path):
            try:
                _r, w = await asyncio.open_unix_connection(path)
                w.close()
                raise SystemExit("another PiLink daemon is already running (%s)" % path)
            except (ConnectionRefusedError, FileNotFoundError):
                os.unlink(path)
        old = os.umask(0o177)
        try:
            self.ctl_server = await asyncio.start_unix_server(self._client, path)
        finally:
            os.umask(old)

    async def serve_forever(self):
        await self.start()
        self._stopping = self.loop.create_future()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                self.loop.add_signal_handler(sig, self.stop)
            except (NotImplementedError, RuntimeError):
                pass
        await self._stopping
        self.close()

    def stop(self):
        if self._stopping and not self._stopping.done():
            self._stopping.set_result(None)

    def close(self):
        if self.injector:
            self.injector.close()
            self.injector = None
        self.clip.stop()
        self._set_flag(False)
        if self.transport:
            self.transport.close()
        if getattr(self, "tcp_server", None):
            self.tcp_server.close()
        if getattr(self, "ctl_server", None):
            self.ctl_server.close()
        try:
            os.unlink(self.sock_path)
        except OSError:
            pass
        if self._tick:
            self._tick.cancel()

    # ------------------------------------------------------------- utilities

    def send(self, data, addr):
        try:
            self.transport.sendto(data, addr)
        except OSError as e:
            log.debug("send to %s failed: %s", addr, e)

    def pairing_open(self):
        now = time.monotonic()
        if now < self.pair_locked_until:
            return False
        auto = not self.store.peers and not self.settings.locked   # first-time setup
        return auto or now < self.pair_open_until

    def connected_peers(self):
        return [p for p, sid in self.current.items() if sid in self.sessions]

    def _later(self, delay, fn, *args):
        return self.loop.call_later(delay, fn, *args)

    def _ensure_tick(self):
        if self._tick is None:
            self._tick = self._later(1.0, self._on_tick)

    # --------------------------------------------------------------- datagram

    def datagram_received(self, data, addr):
        kind, obj = wire.classify(data)
        if kind == "json":
            handler = self._json_handlers.get(obj["t"])
            if handler:
                handler(self, obj, addr)
        elif kind == "sealed":
            self._on_sealed(data, addr)

    # discovery -----------------------------------------------------------

    def _on_discover(self, obj, addr):
        # per sender first, so one noisy host cannot use up the shared budget of everyone
        if not self._disc_src.allow(addr[0]) or not self._disc_rate.allow("all"):
            return
        nonce = b64d(obj.get("nonce"), 16)
        if not nonce:
            return
        raw = obj.get("tags")
        tags = [t for t in (b64d(x, 16) for x in raw[:32]) if t] if isinstance(raw, list) else []
        matched = None
        for peer in self.store.peers.values():
            want = crypto.disc_tag(peer.dk, nonce)
            if any(crypto.mac_ok(want, t) for t in tags):
                matched = peer
                break
        reply = None
        if self.pairing_open():
            reply = {"t": "here", "nonce": b64e(nonce), "name": self.store.name,
                     "id": b64e(self.store.id), "pairing": True}
        elif matched:
            reply = {"t": "here", "nonce": b64e(nonce)}
        if reply is not None:
            if matched:
                reply["rtag"] = b64e(crypto.disc_rtag(matched.dk, nonce))
            self.send(pack_json(reply), addr)

    # pairing -------------------------------------------------------------

    def _on_pair_hello(self, obj, addr):
        pid, commit = b64d(obj.get("pid"), 8), b64d(obj.get("commit"), 32)
        if not pid or not commit:
            return
        p = self.pairing
        if p and p.pid == pid:
            p.addr = addr
            if p.keys_msg:
                self.send(p.keys_msg, addr)
            return
        if p:
            self.send(pack_json({"t": "pair_busy"}), addr)
            return
        now = time.monotonic()
        if now < self.pair_locked_until:
            # "locked" tells the PC to wait (PROTOCOL 3); only while a window would otherwise be
            # open, so unpaired devices still get no answer when pairing is closed
            if (not self.store.peers and not self.settings.locked) or now < self.pair_open_until:
                self.send(pack_json({"t": "pair_abort", "pid": b64e(pid), "reason": "locked"}), addr)
            return
        if not self.pairing_open():
            return
        p = self.pairing = Pairing(pid, addr, clean_name(obj.get("name"), "PC"), commit)
        p.keys_msg = pack_json({"t": "pair_keys", "pid": b64e(pid), "name": self.store.name,
                                "id_pub": b64e(self.store.id_pub), "eph_pub": b64e(p.eph_pub),
                                "rand": b64e(p.rand)})
        self.send(p.keys_msg, addr)
        log.info("pairing request from %r at %s", p.name, addr[0])
        self._pair_event()
        self._spawn_ui()
        self._ensure_tick()

    def _pair_for(self, obj, addr):
        p = self.pairing
        pid = b64d(obj.get("pid"), 8)
        if p and pid and crypto.mac_ok(p.pid, pid):
            p.addr = addr
            return p
        return None

    def _on_pair_reveal(self, obj, addr):
        p = self._pair_for(obj, addr)
        if not p:
            return
        id_pub, eph_pub, rand = (b64d(obj.get("id_pub"), 32), b64d(obj.get("eph_pub"), 32),
                                 b64d(obj.get("rand"), 16))
        if not (id_pub and eph_pub and rand):
            return
        ok_msg = pack_json({"t": "pair_reveal_ok", "pid": b64e(p.pid)})
        if p.revealed:
            if id_pub == p.pc_id_pub:
                self.send(ok_msg, addr)        # our earlier reply was lost
            return
        if not crypto.mac_ok(p.commit, crypto.pair_commit(id_pub, eph_pub, rand)) \
                or id_pub == self.store.id_pub:
            log.warning("pairing from %s: reveal does not match commitment", addr[0])
            self._pair_abort("bad_commit")
            return
        try:
            shared = crypto.x25519(p.eph, eph_pub)
        except ValueError:
            self._pair_abort("bad_commit")
            return
        p.revealed = True
        p.pc_id_pub = id_pub
        p.T = crypto.pair_transcript(id_pub, eph_pub, rand, self.store.id_pub, p.eph_pub, p.rand)
        p.k_confirm, p.dk = crypto.pair_keys(shared, p.T)
        p.fp = crypto.fingerprint(p.T)
        self.send(ok_msg, addr)

    def _on_pair_proof(self, obj, addr):
        p = self._pair_for(obj, addr)
        if not p or not p.revealed:
            return
        got = b64d(obj.get("mac"), 32)
        want = crypto.pair_proof(p.k_confirm, b"PC", p.T, p.code)
        if p.stage in ("confirm", "done"):
            if crypto.mac_ok(want, got):
                self.send(p.proof_ok_msg, addr)
            return
        if not crypto.mac_ok(want, got):
            self.pair_fails += 1
            log.warning("pairing from %r at %s: wrong code (%d/%d)", p.name, addr[0],
                        self.pair_fails, PAIR_MAX_FAILS)
            if self.pair_fails >= PAIR_MAX_FAILS:
                self.pair_fails = 0
                self.pair_locked_until = time.monotonic() + PAIR_LOCK
                log.warning("pairing locked for %d s", PAIR_LOCK)
            self._pair_abort("bad_code")
            return
        p.stage = "confirm"
        p.proof_ok_msg = pack_json({"t": "pair_proof_ok", "pid": b64e(p.pid),
                                    "mac": b64e(crypto.pair_proof(p.k_confirm, b"PI", p.T, p.code))})
        self.send(p.proof_ok_msg, addr)
        self._pair_event()

    def _on_pair_confirm(self, obj, addr):
        p = self._pair_for(obj, addr)
        if not p or p.stage not in ("confirm", "done"):
            return
        if not crypto.mac_ok(crypto.pair_confirm(p.k_confirm, b"OK-PC", p.T), b64d(obj.get("mac"), 32)):
            return
        self.send(pack_json({"t": "pair_confirm_ack", "pid": b64e(p.pid)}), addr)
        if not p.peer_ok:
            p.peer_ok = True
            self._pair_maybe_finish()

    def _on_pair_confirm_ack(self, obj, addr):
        p = self._pair_for(obj, addr)
        if p and p.retx:
            p.retx.cancel()
            p.retx = None

    def _on_pair_abort(self, obj, addr):
        p = self._pair_for(obj, addr)
        if p and p.stage != "done":
            reason = obj.get("reason") if isinstance(obj.get("reason"), str) else "cancel"
            log.info("pairing with %r ended by the PC: %s", p.name, reason[:20])
            self._pair_clear("pc_" + reason[:20])

    def pair_local_confirm(self):
        p = self.pairing
        if not p or p.stage != "confirm" or p.local_ok:
            return False
        p.local_ok = True
        msg = pack_json({"t": "pair_confirm", "pid": b64e(p.pid),
                         "mac": b64e(crypto.pair_confirm(p.k_confirm, b"OK-PI", p.T))})
        self._pair_retx(p, msg, int(PAIR_TIMEOUT / PAIR_RETRY))   # until acked or pairing ends
        self._pair_maybe_finish()
        self._pair_event()
        return True

    def _pair_retx(self, p, msg, tries):
        if self.pairing is not p or tries <= 0:
            p.retx = None
            return
        self.send(msg, p.addr)
        p.retx = self._later(PAIR_RETRY, self._pair_retx, p, msg, tries - 1)

    def _pair_maybe_finish(self):
        p = self.pairing
        if not p or not (p.local_ok and p.peer_ok) or p.stage == "done":
            return
        p.stage = "done"
        p.done_at = time.monotonic()
        self.store.add_peer(Peer(p.pc_id_pub, p.name, p.dk, p.fp))
        self.pair_open_until = 0.0
        self.pair_fails = 0
        log.info("paired with %r (fingerprint %s)", p.name, p.fp)
        self._pair_event()
        self._broadcast_status()

    def pair_local_cancel(self):
        if self.pairing and self.pairing.stage != "done":
            self._pair_abort("cancel")
            return True
        return False

    def _pair_abort(self, reason):
        p = self.pairing
        if p:
            self.send(pack_json({"t": "pair_abort", "pid": b64e(p.pid), "reason": reason}), p.addr)
        self._pair_clear(reason)

    def _pair_clear(self, reason=None):
        p = self.pairing
        if not p:
            return
        if p.retx:
            p.retx.cancel()
        self.pairing = None
        if p.stage != "done":
            self._emit({"event": "pair", "stage": "failed", "name": p.name, "reason": reason or "cancel"})
        self._broadcast_status()

    def _pair_event(self):
        if self.pairing:
            self._emit(dict(self.pairing.ui(), event="pair"))

    def _spawn_ui(self):
        if not self.launch_ui or any(getattr(w, "pilink_ui", False) for w in self.watchers):
            return
        if self.ui_proc and self.ui_proc.poll() is None:
            return
        if not (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY")):
            log.info("no display: confirm pairing with `pilink pair` in a terminal")
            return
        pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = dict(os.environ, PYTHONPATH=pkg_parent)
        try:
            self.ui_proc = subprocess.Popen([sys.executable, "-m", "pilink.prompt"], env=env,
                                            stdin=subprocess.DEVNULL, start_new_session=True)
        except OSError as e:
            log.warning("could not start the pairing window: %s", e)

    # handshake -----------------------------------------------------------

    def _on_hs_init(self, obj, addr):
        if not self._hs_rate.allow(addr[0]):
            return
        pc_id, to = b64d(obj.get("from"), 16), b64d(obj.get("to"), 16)
        eph, n_pc, sig = b64d(obj.get("eph"), 32), b64d(obj.get("n"), 16), b64d(obj.get("sig"), 64)
        if not (pc_id and to and eph and n_pc and sig) or to != self.store.id:
            return
        peer = self.store.peers.get(pc_id)
        if not peer:
            if self._log_rate.allow(addr[0]):
                log.info("ignored handshake from unpaired device at %s", addr[0])
            return
        init = crypto.hs_init_bytes(pc_id, self.store.id, eph, n_pc)
        if not crypto.ed_verify(peer.id_pub, sig, init):
            if self._log_rate.allow(addr[0]):
                log.warning("bad handshake signature claiming to be %r from %s", peer.name, addr[0])
            return
        h = crypto.H(init)
        cached = self.hs_cache.get(pc_id)
        if cached and cached[0] == h:
            self.send(cached[1], addr)
            return
        eph_pi = crypto.x_generate()
        eph_pi_pub = crypto.pub_bytes(eph_pi)
        n_pi, sid = secrets.token_bytes(16), secrets.token_bytes(8)
        try:
            shared = crypto.x25519(eph_pi, eph)
        except ValueError:
            return
        k_pc2pi, k_pi2pc = crypto.session_keys(shared, n_pc, n_pi, pc_id, self.store.id, sid)
        sig_pi = self.store.identity.sign(crypto.hs_resp_bytes(init, self.store.id, eph_pi_pub, n_pi, sid))
        resp = pack_json({"t": "hs_resp", "from": b64e(self.store.id), "eph": b64e(eph_pi_pub),
                          "n": b64e(n_pi), "sid": b64e(sid), "sig": b64e(sig_pi)})
        pending = sorted((s.created, k) for k, s in self.sessions.items() if s.peer == pc_id and not s.live)
        for _, k in pending[:-3]:
            del self.sessions[k]
        self.sessions[sid] = Sess(pc_id, crypto.Session(sid, k_pi2pc, k_pc2pi), addr)
        self.hs_cache[pc_id] = (h, resp)
        self.send(resp, addr)
        self._ensure_tick()

    # sessions ------------------------------------------------------------

    def _on_sealed(self, data, addr):
        s = self.sessions.get(data[4:12])
        if not s:
            return
        inner = s.c.open(data)
        if not inner:
            return
        now = time.monotonic()
        s.last_rx = now
        s.addr = addr
        peer = s.peer
        if not s.live:
            s.live = True
            prev = self.sessions.get(self.current.get(peer))
            if prev is not None and prev is not s:
                prev.retire_at = now + SESSION_GRACE
            self.current[peer] = s.c.sid
            self.hs_cache.pop(peer, None)
            self._on_connected(peer, fresh=prev is None)
        kind = inner[0]
        if kind == wire.IN_INPUT:
            self._on_input(peer, inner)
        elif kind == wire.IN_PING:
            self.send(s.c.seal(bytes([wire.IN_PONG])), addr)
        elif kind == wire.IN_CONTROL:
            obj = wire.parse_control(inner)
            if obj:
                self._on_control(peer, obj)

    def _on_connected(self, peer, fresh):
        if peer == self.share_peer:
            self.share_lost_since = None
        p = self.store.peers.get(peer)
        if fresh:
            log.info("%s connected", p.name if p else peer.hex()[:8])
        self.send_ctrl(peer, {"t": "hello", "name": self.store.name, "app": "pilink-linux 0.1",
                              "caps": ["input-v1"], "boot": self.boot})
        self.send_ctrl(peer, {"t": "share_state", "on": self.share == "on" and self.share_peer == peer})
        w, h = self.screen_size()
        self.send_ctrl(peer, {"t": "screen", "w": w, "h": h})
        if self.share == "requesting":
            self.send_ctrl(peer, {"t": "share_request"})
        self._offer_files([peer])
        if fresh:
            self._broadcast_status()

    def screen_size(self):
        t, size = self._screen
        if size is None or time.monotonic() - t > SCREEN_CACHE:
            size = screen.desktop_size()
            self._screen = (time.monotonic(), size)
        return size

    def send_sealed(self, peer, inner):
        s = self.sessions.get(self.current.get(peer))
        if not s:
            return False
        self.send(s.c.seal(inner), s.addr)
        return True

    def send_ctrl(self, peer, obj):
        cid = self.ctrl_next.get(peer, 1)
        self.ctrl_next[peer] = cid + 1
        obj = dict(obj, id=cid)
        self._ctrl_try(peer, cid, wire.control(obj), CTRL_TRIES)

    def _ctrl_try(self, peer, cid, inner, tries):
        if tries <= 0 or peer not in self.store.peers:
            self.ctrl_pending.pop((peer, cid), None)
            return
        self.send_sealed(peer, inner)
        self.ctrl_pending[(peer, cid)] = self._later(CTRL_RETRY, self._ctrl_try, peer, cid, inner, tries - 1)

    def _on_control(self, peer, obj):
        t = obj["t"]
        cid = obj.get("id")
        if t == "ack":
            h = self.ctrl_pending.pop((peer, cid), None) if isinstance(cid, int) else None
            if h:
                h.cancel()
            return
        if not isinstance(cid, int):
            return
        self.send_sealed(peer, wire.control({"t": "ack", "id": cid}))
        now = time.monotonic()
        if t == "hello":
            # A restarted PC app starts its ids at 1 again: forget the old instance's ids before
            # the duplicate check, or its hello (and later messages) would be dropped as seen.
            boot = obj.get("boot") if isinstance(obj.get("boot"), str) else None
            old_boot = self.peer_info.get(peer, {}).get("boot")
            boot_changed = bool(boot and old_boot and boot != old_boot)
            if boot_changed:
                self.ctrl_seen[peer] = {}
                self.seq_mark.pop(peer, None)
        seen = self.ctrl_seen.setdefault(peer, {})
        if cid in seen:
            return
        seen[cid] = now
        if len(seen) > 64:
            for k in [k for k, v in seen.items() if now - v > 60]:
                del seen[k]
        if t == "hello":
            info = self.peer_info.setdefault(peer, {})
            info.update(name=clean_name(obj.get("name"), "PC"), boot=boot,
                        app=clean_name(obj.get("app"), ""))
            if self.injector and self.share_peer == peer:
                self.injector.reset_stream(boot, fresh=boot_changed)
        elif t == "share_accept":
            if self.share == "requesting":
                self.start_share(peer)
        elif t == "share_request":
            # the PC side asks to share (its user is at the PC): paired PCs are trusted
            if self.share in ("off", "requesting"):
                self.start_share(peer)
            elif self.share_peer == peer:
                self.send_ctrl(peer, {"t": "share_state", "on": True})   # repeat: confirm (5.4)
            else:
                self.send_ctrl(peer, {"t": "share_state", "on": False})
        elif t == "share_decline":
            if self.share == "requesting":
                log.info("sharing declined on the PC")
                self.share = "off"
                self._emit({"event": "notice", "text": "Sharing declined on the PC"})
                self._broadcast_status()
        elif t == "share_stop":
            if self.share == "requesting" or (self.share == "on" and self.share_peer == peer):
                self.stop_share(notify_peer=False)
        elif t == "clip":
            text = obj.get("text")
            if self.share == "on" and peer == self.share_peer and isinstance(text, str) \
                    and len(text.encode()) <= CLIP_INLINE * 4 and self.allowed(peer, "clipboard"):
                self.clip.set(text)
        elif t == "gesture":
            self._gesture(peer, obj.get("g"))
        elif t == "file_result":
            self._file_result(peer, obj)

    # sharing -------------------------------------------------------------

    def request_share(self):
        if self.share != "off":
            return {"ok": True, "share": self.share}
        peers = self.connected_peers()
        if not peers:
            return {"ok": False, "error": "no PC connected"}
        self.share = "requesting"
        self.share_since = time.monotonic()
        for peer in peers:
            self.send_ctrl(peer, {"t": "share_request"})
        self._broadcast_status()
        self._ensure_tick()
        return {"ok": True, "share": self.share}

    def allowed(self, peer, perm):
        return self.settings.allowed(peer, perm)

    def start_share(self, peer):
        if not self.allowed(peer, "input"):
            p = self.store.peers.get(peer)
            log.info("sharing refused: %s may not use its keyboard and mouse here", p.name if p else "?")
            self.share = "off"
            self.send_ctrl(peer, {"t": "share_stop"})
            self._emit({"event": "notice", "text": "%s is not allowed to share its keyboard and mouse "
                        "(PiLink Settings)" % (p.name if p else "This PC")})
            self._broadcast_status()
            return
        try:
            sink = self.sink_factory()
        except OSError as e:
            log.error("cannot open /dev/uinput: %s", e)
            self.share = "off"
            self.send_ctrl(peer, {"t": "share_stop"})
            self._emit({"event": "notice", "text": "Cannot create input devices: %s" % e})
            self._broadcast_status()
            return
        self.injector = Injector(sink)
        boot = self.peer_info.get(peer, {}).get("boot")
        self.injector.reset_stream(boot)
        mark = self.seq_mark.get(peer)
        if mark:
            self.injector.resume(*mark)
        self.share, self.share_peer = "on", peer
        self.share_lost_since = None
        self._set_flag(True)
        self.clip.start()
        self.last_input = time.monotonic()
        self.silence_released = True
        p = self.store.peers.get(peer)
        log.info("sharing on with %s", p.name if p else "?")
        for other in self.connected_peers():
            self.send_ctrl(other, {"t": "share_state", "on": other == peer})
        self._broadcast_status()
        self._ensure_tick()

    def stop_share(self, notify_peer=True):
        if self.share == "off":
            return
        was = self.share_peer
        if self.injector:
            if was is not None:
                self.seq_mark[was] = (self.injector.boot, self.injector.last_seq)
            self.injector.close()
            self.injector = None
        self.share, self.share_peer = "off", None
        self._set_flag(False)
        self.clip.stop()
        self.clip_offer = None
        for peer in self.connected_peers():
            if notify_peer and (peer == was or was is None):
                self.send_ctrl(peer, {"t": "share_stop"})
            self.send_ctrl(peer, {"t": "share_state", "on": False})
        log.info("sharing off")
        self._broadcast_status()

    def _on_input(self, peer, inner):
        if self.share != "on" or peer != self.share_peer or not self.injector:
            return
        if not self.allowed(peer, "input"):          # switched off in Settings while sharing
            self.stop_share()
            return
        st = wire.InputState.unpack(inner)
        if st is None:
            return
        self.last_input = time.monotonic()
        self.silence_released = not st.active
        self.injector.apply(st)

    # housekeeping --------------------------------------------------------

    def _on_tick(self):
        self._tick = None
        try:
            self._tick_body()
        except Exception:
            log.exception("housekeeping failed")
        finally:
            # always keep the timer alive: it releases keys when the PC goes silent
            if self.sessions or self.pairing or self.share != "off" or self.pair_open_until \
                    or time.monotonic() < self.pair_locked_until:
                self._ensure_tick()

    def _tick_body(self):
        now = time.monotonic()
        changed = False
        for sid, s in list(self.sessions.items()):
            dead = (not s.live and now - s.created > PENDING_MAX_AGE) or \
                   (s.live and now - s.last_rx > SESSION_IDLE) or now > s.retire_at
            if dead:
                del self.sessions[sid]
                if self.current.get(s.peer) == sid:
                    del self.current[s.peer]
                    changed = True
                    p = self.store.peers.get(s.peer)
                    log.info("%s disconnected", p.name if p else s.peer.hex()[:8])
                    if s.peer == self.share_peer:
                        self.share_lost_since = now
        p = self.pairing
        if p:
            if p.stage == "done" and now - p.done_at > PAIR_DONE_LINGER:
                self._pair_clear()
            elif p.stage != "done" and now - p.started > PAIR_TIMEOUT:
                log.info("pairing with %r timed out", p.name)
                self._pair_abort("timeout")
        if self.share == "requesting" and now - self.share_since > SHARE_REQUEST_TIMEOUT:
            self.share = "off"
            self._emit({"event": "notice", "text": "No answer from the PC"})
            changed = True
        if self.share == "on":
            if not self.silence_released and now - self.last_input > INPUT_SILENCE:
                self.injector.release_all()
                self.silence_released = True
            if self.share_lost_since is not None and now - self.share_lost_since > SHARE_LOST_OFF:
                self.stop_share(notify_peer=False)
        if self.pair_open_until and now >= self.pair_open_until and not self.pairing:
            self.pair_open_until = 0.0
            changed = True
        if self.offers.items and self.current and now - self._last_offer_round > OFFER_REPEAT:
            self._offer_files(self.connected_peers())
        if self.share == "on" and self.clip.task is None and now - self._clip_retry > 10:
            self._clip_retry = now                   # wl-paste --watch exited: follow the clipboard again
            self.clip.start()
        if changed:
            self._broadcast_status()

    # --------------------------------------------------------- control socket

    def status(self):
        now = time.monotonic()
        peers = []
        for peer in self.store.peers.values():
            s = self.sessions.get(self.current.get(peer.id))
            peers.append({"id": peer.id.hex(), "name": peer.name, "fp": peer.fp,
                          "paired_at": peer.paired_at, "connected": s is not None,
                          "addr": s.addr[0] if s else None})
        return {"name": self.store.name, "id": self.store.id.hex(), "port": self.port,
                "pairing_open": self.pairing_open(),
                "pair_window_left": max(0, int(self.pair_open_until - now)) if self.store.peers else None,
                "pair_locked": now < self.pair_locked_until,
                "pairing": self.pairing.ui() if self.pairing else None,
                "share": self.share,
                "share_peer": self.store.peers[self.share_peer].name
                if self.share_peer in self.store.peers else None,
                "peers": peers, "dry_run": self.dry_run,
                "files_waiting": len(self.offers.items), "clipboard": self.clip.available,
                "settings_locked": self.settings.locked}

    def _emit(self, obj):
        line = (json.dumps(obj) + "\n").encode()
        for w in list(self.watchers):
            try:
                w.write(line)
            except (ConnectionError, RuntimeError):
                self.watchers.discard(w)

    def _broadcast_status(self):
        if self.watchers:
            self._emit(dict(self.status(), event="status"))

    LOCKED_CMDS = ("pair", "reset", "remove")

    def command(self, req, writer=None, password_ok=False):
        cmd = req.get("cmd")
        if cmd in self.LOCKED_CMDS and self.settings.locked and not password_ok and \
                not self.settings.check_password(req.get("password")):
            return {"ok": False, "error": "locked", "locked": True}
        if cmd == "status":
            return dict(self.status(), ok=True)
        if cmd == "watch":
            writer.pilink_ui = bool(req.get("ui"))
            self.watchers.add(writer)
            self._pair_event()
            return dict(self.status(), ok=True, event="status")
        if cmd == "pair":
            self.pair_open_until = time.monotonic() + PAIR_WINDOW
            self._ensure_tick()
            self._broadcast_status()
            return dict(self.status(), ok=True)
        if cmd == "pair_close":
            self.pair_open_until = 0.0
            self._broadcast_status()
            return {"ok": True}
        if cmd == "pair_confirm":
            return {"ok": self.pair_local_confirm()}
        if cmd == "pair_cancel":
            return {"ok": self.pair_local_cancel()}
        if cmd == "share":
            return self.request_share()
        if cmd == "stop":
            self.stop_share()
            return {"ok": True}
        if cmd == "toggle":
            if self.share == "off":
                return self.request_share()
            self.stop_share()
            return {"ok": True, "share": "off"}
        if cmd == "send":
            return self.send_files(req.get("paths"))
        if cmd == "reset":
            return self.reset(bool(req.get("identity")))
        if cmd == "remove":
            prefix = str(req.get("id", "")).strip().lower()
            match = [p for p in self.store.peers if p.hex().startswith(prefix)] if prefix else []
            if len(match) != 1:
                return {"ok": False, "error": "no single paired device matches that id"}
            return self.remove_peer(match[0])
        return {"ok": False, "error": "unknown command"}

    # ---- sharing extras: flag file, clipboard, gestures, files ----------------------------

    def _set_flag(self, on):
        """$XDG_RUNTIME_DIR/pilink.sharing exists while sharing is on (for panels/dashboards)."""
        try:
            if on:
                with open(self._flag, "w") as f:
                    f.write("on\n")
            elif os.path.exists(self._flag):
                os.unlink(self._flag)
        except OSError:
            pass

    def _on_local_clip(self, text):
        peer = self.share_peer
        if self.share != "on" or peer not in self.current or not self.allowed(peer, "clipboard"):
            return
        self.clip_seq += 1
        cid = "%s:%d" % (self.boot[:8], self.clip_seq)
        self.clip_offer = (cid, text)
        data = text.encode()
        if len(data) <= CLIP_INLINE:
            self.send_ctrl(peer, {"t": "clip", "cid": cid, "text": text})
        else:
            self.send_ctrl(peer, {"t": "clip", "cid": cid, "len": len(data)})

    def _gesture(self, peer, name):
        if not self.allowed(peer, "gestures"):
            return
        sharing = self.share == "on" and peer == self.share_peer
        act = self.gestures.action(name, sharing)
        if not act:
            return
        if "run" in act:
            if self.allowed(peer, "commands"):
                Gestures.run(act)
            return
        inj = self.injector if sharing else None
        if not inj:
            return
        release = None
        if "keys" in act and isinstance(act["keys"], list):
            from .gestures import key_code
            codes = [c for c in (key_code(k) for k in act["keys"][:6]) if c]
            if codes:
                release = inj.press_combo(codes)
        elif act.get("click") in ("left", "right", "middle"):
            from . import uinput
            release = inj.press_button({"left": uinput.BTN_LEFT, "right": uinput.BTN_RIGHT,
                                        "middle": uinput.BTN_MIDDLE}[act["click"]])
        elif act.get("zoom") in (1, -1):
            release = inj.zoom(act["zoom"])
        if release:
            self._later(0.02, release)

    def send_files(self, paths):
        if not isinstance(paths, list) or not paths:
            return {"ok": False, "error": "no files given"}
        added = []
        try:
            for path in paths[:32]:
                added.append(self.offers.add(str(path)))
        except ValueError as e:
            for o in added:
                self.offers.remove(o["id"])
            return {"ok": False, "error": str(e)}
        peers = [p for p in self.connected_peers() if self.allowed(p, "files_out")]
        for peer in peers:
            for o in added:
                self.send_ctrl(peer, {"t": "file_offer", "fid": o["id"], "name": o["name"], "size": o["size"]})
        self._broadcast_status()
        return {"ok": True, "queued": len(added), "connected": bool(peers)}

    def _offer_files(self, peers):
        self._last_offer_round = time.monotonic()
        self.offers.prune()
        peers = [p for p in peers if self.allowed(p, "files_out")]
        for o in list(self.offers.items.values()):
            for peer in peers:
                self.send_ctrl(peer, {"t": "file_offer", "fid": o["id"], "name": o["name"], "size": o["size"]})

    def _file_result(self, peer, obj):
        oid, status = obj.get("fid"), obj.get("status")
        o = self.offers.items.get(oid) if isinstance(oid, str) else None
        if not o or status not in ("accepted", "done", "declined", "failed"):
            return
        if status == "accepted":
            return
        self.offers.remove(oid)
        for other in self.connected_peers():
            if other != peer:
                self.send_ctrl(other, {"t": "file_cancel", "fid": oid})
        pc = self.store.peers.get(peer)
        who = pc.name if pc else "the PC"
        if status == "done":
            notify("Sent to %s" % who, o["name"])
        elif status == "declined":
            notify("%s declined the file" % who, o["name"])
        else:
            detail = obj.get("detail") if isinstance(obj.get("detail"), str) else ""
            notify("Sending to %s failed" % who, ("%s: %s" % (o["name"], detail[:120])).rstrip(": "))
        log.info("file %r: %s", o["name"], status)
        self._broadcast_status()

    async def _stream_client(self, reader, writer):
        addr = writer.get_extra_info("peername") or ("?",)
        ip = addr[0]
        # Unauthenticated connections get their own small budget, so idle connections from an
        # unpaired host cannot take the slots that paired PCs need for clipboard and files.
        if sum(self.handshaking.values()) >= MAX_HANDSHAKES or \
                self.handshaking.get(ip, 0) >= MAX_HANDSHAKES_PER_IP or not self._stream_rate.allow(ip):
            writer.close()
            return
        self.handshaking[ip] = self.handshaking.get(ip, 0) + 1
        counted = False
        try:
            try:
                peer_rec, ch = await server_handshake(reader, writer, self.store)
            finally:
                self.handshaking[ip] -= 1
                if not self.handshaking[ip]:
                    del self.handshaking[ip]
            if self.streams >= MAX_STREAMS:
                return
            self.streams += 1
            counted = True
            peer = peer_rec.id
            req = await ch.recv_json()
            op = req.get("op")
            sharing = self.share == "on" and peer == self.share_peer
            need = {"clip_pull": "clipboard", "clip_push": "clipboard", "file_pull": "files_out",
                    "file_push": "files_in"}.get(op)
            if need and not self.allowed(peer, need):
                await ch.send_json({"ok": False, "error": "not allowed"})
                return
            if op == "clip_pull":
                offer = self.clip_offer
                if sharing and offer and req.get("cid") == offer[0]:
                    data = offer[1].encode()
                    await ch.send_json({"ok": True, "len": len(data)})
                    await ch.send_data(data[i:i + CHUNK] for i in range(0, len(data), CHUNK))
                else:
                    await ch.send_json({"ok": False, "error": "gone"})
            elif op == "clip_push":
                if not sharing:
                    await ch.send_json({"ok": False, "error": "not sharing"})
                    return
                await ch.send_json({"ok": True})
                data = await ch.recv_data(CLIP_MAX)
                if not (self.share == "on" and peer == self.share_peer):
                    await ch.send_json({"ok": False, "error": "not sharing"})   # stopped meanwhile
                    return
                try:
                    self.clip.set(data.decode("utf-8"))
                except UnicodeDecodeError:
                    await ch.send_json({"ok": False, "error": "not UTF-8"})
                    return
                await ch.send_json({"ok": True})
            elif op == "file_pull":
                o = self.offers.valid(req.get("fid")) if isinstance(req.get("fid"), str) else None
                if not o:
                    await ch.send_json({"ok": False, "error": "gone"})
                    return
                await ch.send_json({"ok": True, "name": o["name"], "size": o["size"]})
                left = o["size"]           # exactly what was offered, even if the file grew
                with open(o["path"], "rb") as f:
                    while left > 0:
                        chunk = await self.loop.run_in_executor(None, f.read, min(CHUNK, left))
                        if not chunk:
                            break
                        left -= len(chunk)
                        await ch.send(0x02, chunk)
                await ch.send(0x03)
            elif op == "file_push":
                if peer not in self.current:           # spec 7.3: needs a live session
                    await ch.send_json({"ok": False, "error": "no session"})
                    return
                await self._receive_file(peer, ch, req)
            else:
                await ch.send_json({"ok": False, "error": "unknown op"})
        except (StreamError, asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, OSError) as e:
            log.debug("stream from %s ended: %s", addr[0], e)
        finally:
            if counted:
                self.streams -= 1
            writer.close()

    async def _receive_file(self, peer, ch, req):
        size = req.get("size")
        if not isinstance(size, int) or size < 0:
            await ch.send_json({"ok": False, "error": "bad size"})
            return
        directory = self._download_dir or self.settings.download_dir() or transfers.download_dir()
        os.makedirs(directory, exist_ok=True)
        st = os.statvfs(directory)
        if size > st.f_bavail * st.f_frsize - FREE_SPACE_MARGIN:
            await ch.send_json({"ok": False, "error": "not enough space"})
            return
        name = transfers.safe_name(req.get("name"))
        part = transfers.unique_path(directory, name + ".part")
        await ch.send_json({"ok": True})
        try:
            with open(part, "wb") as f:
                got = await ch.recv_data(size, sink=f.write)
            if got != size:
                raise StreamError("size mismatch")
            path = transfers.unique_path(directory, name)
            os.replace(part, path)
        except BaseException:
            try:
                os.unlink(part)
            except OSError:
                pass
            raise
        pc = self.store.peers.get(peer)
        notify("Received from %s" % (pc.name if pc else "PC"), os.path.basename(path))
        log.info("received file %r", os.path.basename(path))
        await ch.send_json({"ok": True, "saved_as": os.path.basename(path)})

    def reset(self, identity=False):
        """Forgets every paired PC (and optionally makes a new identity): back to first-time setup."""
        names = [p.name for p in self.store.peers.values()]
        for peer in list(self.store.peers):
            self.remove_peer(peer)
        if self.pairing:
            self._pair_abort("cancel")
        self.pair_fails, self.pair_locked_until = 0, 0.0
        if identity:
            self.store.reset_identity()
            log.info("new identity %s", self.store.id.hex()[:8])
        log.info("reset: pairing is open again")
        self._broadcast_status()
        return {"ok": True, "removed": names, "id": self.store.id.hex()}

    def remove_peer(self, peer):
        name = self.store.peers[peer].name
        if self.share_peer == peer:
            self.stop_share(notify_peer=True)
        self.store.remove_peer(peer)
        try:
            self.settings.forget_peer(peer)
        except (OSError, ValueError) as e:
            log.warning("could not remove its settings: %s", e)
        for sid in [k for k, s in self.sessions.items() if s.peer == peer]:
            del self.sessions[sid]
        self.current.pop(peer, None)
        self.hs_cache.pop(peer, None)
        for key in [k for k in self.ctrl_pending if k[0] == peer]:
            self.ctrl_pending.pop(key).cancel()
        log.info("removed paired device %r", name)
        self._broadcast_status()
        return {"ok": True, "removed": name}

    async def _client(self, reader, writer):
        fails = 0
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                try:
                    req = json.loads(line)
                except (ValueError, RecursionError):
                    req = None
                if not isinstance(req, dict):
                    resp = {"ok": False, "error": "bad json"}
                elif req.get("cmd") in self.LOCKED_CMDS and self.settings.locked:
                    # scrypt takes ~55 ms here: off the event loop (input keeps flowing), and
                    # wrong passwords cost a growing delay so guessing over the socket is slow
                    ok = await self.loop.run_in_executor(
                        None, self.settings.check_password, req.get("password"))
                    if ok:
                        fails = 0
                        resp = self.command(req, writer, password_ok=True)
                    else:
                        fails += 1
                        await asyncio.sleep(min(30, 2 ** fails))
                        resp = {"ok": False, "error": "locked", "locked": True}
                else:
                    resp = self.command(req, writer)
                writer.write((json.dumps(resp) + "\n").encode())
                await writer.drain()
        except (ConnectionError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            self.watchers.discard(writer)
            writer.close()

    _json_handlers = {
        "discover": _on_discover,
        "pair_hello": _on_pair_hello,
        "pair_reveal": _on_pair_reveal,
        "pair_proof": _on_pair_proof,
        "pair_confirm": _on_pair_confirm,
        "pair_confirm_ack": _on_pair_confirm_ack,
        "pair_abort": _on_pair_abort,
        "hs_init": _on_hs_init,
    }


class _Proto(asyncio.DatagramProtocol):
    def __init__(self, daemon):
        self.d = daemon
        self._last_err = 0.0
        self._errs = 0

    def datagram_received(self, data, addr):
        try:
            self.d.datagram_received(data, addr)
        except Exception:      # one bad packet must never stop the daemon
            self._errs += 1    # nor flood the journal: one traceback per 10 s at most
            now = time.monotonic()
            if now - self._last_err >= 10:
                self._last_err = now
                log.exception("error handling packet from %s (%d since last report)",
                              addr[0] if addr else "?", self._errs)
                self._errs = 0

    def error_received(self, exc):
        log.debug("socket error: %s", exc)


def run(port=PORT, dry_run=False, launch_ui=True, config=None):
    store = Store(config)
    daemon = Daemon(store, port=port, dry_run=dry_run, launch_ui=launch_ui)
    asyncio.run(daemon.serve_forever())
