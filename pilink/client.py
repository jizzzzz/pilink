"""Reference PC-side implementation of the PiLink protocol (blocking, single socket).

Not the Windows app: it exists to test the Linux receiver end to end, to generate the published
test vectors, and as readable reference code for anyone writing another client.
"""
import asyncio
import secrets
import socket
import time

from . import crypto, wire
from .store import Peer, Store
from .stream import CHUNK, client_handshake
from .wire import b64d, b64e, pack_json

PORT = 4260


class PairError(Exception):
    pass


def default_targets(port=PORT):
    """IPv6 link-local all-nodes on every interface plus IPv4 broadcast."""
    targets = [("255.255.255.255", port)]
    for idx, name in socket.if_nameindex():
        if name != "lo":
            targets.append(("ff02::1", port, 0, idx))
    return targets


class Client:
    def __init__(self, store_dir=None, name="PiLink-test-PC"):
        self.store = Store(store_dir)
        self.name = name
        self.sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.sock.bind(("::", 0))
        self.session = None
        self.pi = None
        self.pi_addr = None
        self.boot = b64e(secrets.token_bytes(8))
        self.ctrl_id = 0
        self.received = []          # control messages from the Pi (acks excluded)
        self.pongs = 0
        self._seen_ids = set()
        self.pi_boot = None

    def close(self):
        self.sock.close()

    # -------------------------------------------------------------- basics

    def _send(self, data, addr):
        if len(addr) == 2 and ":" not in addr[0]:
            addr = ("::ffff:" + addr[0], addr[1])
        try:
            self.sock.sendto(data, addr)
        except OSError:
            pass

    def _recv(self, until):
        """One datagram before monotonic time `until`, or (None, None)."""
        left = until - time.monotonic()
        if left <= 0:
            return None, None
        self.sock.settimeout(left)
        try:
            return self.sock.recvfrom(2048)
        except (socket.timeout, BlockingIOError):
            return None, None

    def _exchange(self, data, addr, want, retry=1.0, tries=5):
        """Send `data` (re-sent every `retry` s) until a JSON reply with t in `want` arrives."""
        for _ in range(tries):
            self._send(data, addr)
            until = time.monotonic() + retry
            while True:
                pkt, src = self._recv(until)
                if pkt is None:
                    break
                kind, obj = wire.classify(pkt)
                if kind == "json" and obj["t"] in want:
                    return obj, src
                if kind == "sealed":
                    self._handle_sealed(pkt, src)
        return None, None

    # ----------------------------------------------------------- discovery

    def discover(self, targets=None, timeout=2.0):
        nonce = secrets.token_bytes(16)
        tags = [b64e(crypto.disc_tag(p.dk, nonce)) for p in self.store.peers.values()]
        msg = pack_json({"t": "discover", "nonce": b64e(nonce), "tags": tags})
        for t in targets or default_targets():
            self._send(msg, t)
        found, end = {}, time.monotonic() + timeout
        while True:
            pkt, src = self._recv(end)
            if pkt is None:
                break
            kind, obj = wire.classify(pkt)
            if kind != "json" or obj["t"] != "here" or b64d(obj.get("nonce"), 16) != nonce:
                continue
            entry = {"addr": src, "pairing": bool(obj.get("pairing")), "peer": None,
                     "name": obj.get("name"), "id": b64d(obj.get("id"), 16)}
            rtag = b64d(obj.get("rtag"), 16)
            if rtag:
                for p in self.store.peers.values():
                    if crypto.mac_ok(crypto.disc_rtag(p.dk, nonce), rtag):
                        entry["peer"] = p
                        entry["name"], entry["id"] = p.name, p.id
            if entry["id"] or entry["peer"]:
                found[src] = entry
        return list(found.values())

    # ------------------------------------------------------------- pairing

    def pair(self, addr, get_code, confirm=lambda fp: True, wait_pi=60.0):
        """Pairs with the Pi at addr. get_code() returns the 4 digits; confirm(fp) -> bool."""
        pid = secrets.token_bytes(8)
        eph = crypto.x_generate()
        eph_pub, rand = crypto.pub_bytes(eph), secrets.token_bytes(16)
        id_pub = self.store.id_pub
        hello = pack_json({"t": "pair_hello", "pid": b64e(pid), "name": self.name,
                           "commit": b64e(crypto.pair_commit(id_pub, eph_pub, rand))})

        def abort(reason):
            self._send(pack_json({"t": "pair_abort", "pid": b64e(pid), "reason": reason}), addr)
            raise PairError(reason)

        obj, addr = self._exchange(hello, addr, {"pair_keys", "pair_busy", "pair_abort"})
        if not obj:
            raise PairError("no answer")
        if obj["t"] != "pair_keys":
            raise PairError(obj.get("reason") or obj["t"])
        pi_name = obj.get("name") or "pi"
        pi_pub, pi_eph, pi_rand = (b64d(obj.get("id_pub"), 32), b64d(obj.get("eph_pub"), 32),
                                   b64d(obj.get("rand"), 16))
        if not (pi_pub and pi_eph and pi_rand):
            abort("bad_keys")
        T = crypto.pair_transcript(id_pub, eph_pub, rand, pi_pub, pi_eph, pi_rand)
        k_confirm, dk = crypto.pair_keys(crypto.x25519(eph, pi_eph), T)
        reveal = pack_json({"t": "pair_reveal", "pid": b64e(pid), "id_pub": b64e(id_pub),
                            "eph_pub": b64e(eph_pub), "rand": b64e(rand)})
        obj, _ = self._exchange(reveal, addr, {"pair_reveal_ok", "pair_abort"})
        if not obj or obj["t"] != "pair_reveal_ok":
            raise PairError(obj.get("reason") if obj else "no answer")

        code = get_code()
        proof = pack_json({"t": "pair_proof", "pid": b64e(pid),
                           "mac": b64e(crypto.pair_proof(k_confirm, b"PC", T, code))})
        obj, _ = self._exchange(proof, addr, {"pair_proof_ok", "pair_abort"})
        if not obj:
            raise PairError("no answer")
        if obj["t"] == "pair_abort":
            raise PairError(obj.get("reason", "abort"))
        if not crypto.mac_ok(crypto.pair_proof(k_confirm, b"PI", T, code), b64d(obj.get("mac"), 32)):
            abort("bad_code")

        fp = crypto.fingerprint(T)
        if not confirm(fp):
            abort("cancel")
        mine = pack_json({"t": "pair_confirm", "pid": b64e(pid),
                          "mac": b64e(crypto.pair_confirm(k_confirm, b"OK-PC", T))})
        want_pi = crypto.pair_confirm(k_confirm, b"OK-PI", T)
        acked = pi_ok = False
        end = time.monotonic() + wait_pi
        next_send = 0.0
        tries = 0
        while not (acked and pi_ok):
            now = time.monotonic()
            if now > end:
                abort("timeout")
            if not acked and now >= next_send:
                if tries >= 5 and not pi_ok:
                    tries = 0             # keep nudging while the Pi user decides
                self._send(mine, addr)
                tries += 1
                next_send = now + 1.0
            pkt, _src = self._recv(min(end, next_send if not acked else end))
            if pkt is None:
                continue
            kind, obj = wire.classify(pkt)
            if kind != "json" or b64d(obj.get("pid"), 8) != pid:
                continue
            if obj["t"] == "pair_confirm_ack":
                acked = True
            elif obj["t"] == "pair_confirm" and crypto.mac_ok(want_pi, b64d(obj.get("mac"), 32)):
                pi_ok = True
                self._send(pack_json({"t": "pair_confirm_ack", "pid": b64e(pid)}), addr)
            elif obj["t"] == "pair_abort":
                raise PairError(obj.get("reason", "abort"))
        peer = Peer(pi_pub, pi_name, dk, fp)
        self.store.add_peer(peer)
        return peer, fp

    # ------------------------------------------------------------- session

    def connect(self, peer, addr):
        eph = crypto.x_generate()
        eph_pub, n_pc = crypto.pub_bytes(eph), secrets.token_bytes(16)
        init = crypto.hs_init_bytes(self.store.id, peer.id, eph_pub, n_pc)
        msg = pack_json({"t": "hs_init", "from": b64e(self.store.id), "to": b64e(peer.id),
                         "eph": b64e(eph_pub), "n": b64e(n_pc), "sig": b64e(self.store.identity.sign(init))})
        obj, addr = self._exchange(msg, addr, {"hs_resp"}, retry=1.0, tries=3)
        if not obj:
            return False
        pi_eph, n_pi, sid, sig = (b64d(obj.get("eph"), 32), b64d(obj.get("n"), 16),
                                  b64d(obj.get("sid"), 8), b64d(obj.get("sig"), 64))
        if not (pi_eph and n_pi and sid and sig) or b64d(obj.get("from"), 16) != peer.id:
            return False
        if not crypto.ed_verify(peer.id_pub, sig, crypto.hs_resp_bytes(init, peer.id, pi_eph, n_pi, sid)):
            return False
        k_pc2pi, k_pi2pc = crypto.session_keys(crypto.x25519(eph, pi_eph), n_pc, n_pi,
                                               self.store.id, peer.id, sid)
        self.session = crypto.Session(sid, k_pc2pi, k_pi2pc)
        self.pi, self.pi_addr = peer, addr
        self.send_inner(bytes([wire.IN_PING]))
        self.send_ctrl({"t": "hello", "name": self.name, "app": "pilink-reference",
                        "caps": ["input-v1"], "boot": self.boot})
        return True

    def send_inner(self, inner):
        self._send(self.session.seal(inner), self.pi_addr)

    def send_ctrl(self, obj):
        self.ctrl_id += 1
        self.send_inner(wire.control(dict(obj, id=self.ctrl_id)))

    def send_input(self, state):
        self.send_inner(state.pack())

    def _handle_sealed(self, pkt, src):
        if not self.session or pkt[4:12] != self.session.sid:
            return
        inner = self.session.open(pkt)
        if not inner:
            return
        self.pi_addr = src
        if inner[0] == wire.IN_PONG:
            self.pongs += 1
        elif inner[0] == wire.IN_CONTROL:
            obj = wire.parse_control(inner)
            if obj and obj["t"] != "ack" and isinstance(obj.get("id"), int):
                self.send_inner(wire.control({"t": "ack", "id": obj["id"]}))
                if obj["t"] == "hello" and isinstance(obj.get("boot"), str):
                    if self.pi_boot and obj["boot"] != self.pi_boot:
                        self._seen_ids.clear()          # the Pi restarted: its ids start at 1 again
                    self.pi_boot = obj["boot"]
                if obj["id"] not in self._seen_ids:
                    self._seen_ids.add(obj["id"])
                    self.received.append(obj)

    def poll(self, seconds):
        """Processes incoming packets for `seconds`."""
        end = time.monotonic() + seconds
        while True:
            pkt, src = self._recv(end)
            if pkt is None:
                return
            kind, _obj = wire.classify(pkt)
            if kind == "sealed":
                self._handle_sealed(pkt, src)

    def wait_for(self, t, seconds=3.0):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            for m in self.received:
                if m["t"] == t:
                    self.received.remove(m)
                    return m
            self.poll(0.05)
        return None

    # -------------------------------------------------------------- stream

    def stream(self, req, send=None, recv_limit=0):
        """One request on the encrypted TCP channel. Returns (reply, data, final)."""
        return asyncio.run(self._stream(req, send, recv_limit))

    async def _stream(self, req, send, recv_limit):
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(self.pi_addr)
        sock.setblocking(False)
        reader, writer = await asyncio.open_connection(sock=sock)
        try:
            ch = await client_handshake(reader, writer, self.store, self.pi)
            await ch.send_json(req)
            reply = await ch.recv_json()
            data = final = None
            if reply.get("ok"):
                if send is not None:
                    await ch.send_data(send[i:i + CHUNK] for i in range(0, len(send), CHUNK))
                    final = await ch.recv_json()
                elif recv_limit:
                    data = await ch.recv_data(recv_limit)
            return reply, data, final
        finally:
            writer.close()
