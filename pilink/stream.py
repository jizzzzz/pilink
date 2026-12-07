"""PiLink stream channel: an encrypted TCP connection on the same port (4260) for data too big
for one datagram (clipboard text, files). The PC always opens it, so it needs no inbound port.

Framing: every frame is a u32 big-endian length followed by that many bytes.
  1. PC -> Pi  plaintext "PL1"+0x01+JSON st_init  (signed like hs_init, label PILINK-ST1-INIT)
  2. Pi -> PC  plaintext "PL1"+0x01+JSON st_resp  (signed like hs_resp, label PILINK-ST1-RESP)
  3. then encrypted frames: ChaCha20-Poly1305, key per direction, nonce = 4 zero bytes || u64
     counter (starts at 0 per direction, +1 per frame), no AAD.
     Plaintext: 1 byte kind (0x01 JSON, 0x02 data, 0x03 end of data) + payload.
One request per connection: the PC sends a JSON request; see docs/PROTOCOL.md section 7.
"""
import asyncio
import json
import secrets
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import crypto
from .wire import b64d, b64e

MAX_FRAME = 65536 + 64
CHUNK = 65536
K_JSON, K_DATA, K_END = 0x01, 0x02, 0x03


class StreamError(Exception):
    pass


def st_init_bytes(pc_id, pi_id, eph, n):
    return b"PILINK-ST1-INIT" + pc_id + pi_id + eph + n


def st_resp_bytes(init, pi_id, eph, n, sid):
    return b"PILINK-ST1-RESP" + crypto.H(init) + pi_id + eph + n + sid


def st_keys(shared, n_pc, n_pi, pc_id, pi_id, sid):
    okm = crypto.hkdf(shared, n_pc + n_pi, b"PILINK stream v1" + pc_id + pi_id + sid, 64)
    return okm[:32], okm[32:]


class Channel:
    """Encrypted framed channel over an asyncio stream pair."""

    def __init__(self, reader, writer, send_key, recv_key, timeout=30):
        self.r, self.w = reader, writer
        self.tx, self.rx = ChaCha20Poly1305(send_key), ChaCha20Poly1305(recv_key)
        self.tx_ctr = self.rx_ctr = 0
        self.timeout = timeout

    async def send(self, kind, payload=b""):
        ct = self.tx.encrypt(b"\0\0\0\0" + struct.pack(">Q", self.tx_ctr), bytes([kind]) + payload, None)
        self.tx_ctr += 1
        self.w.write(struct.pack(">I", len(ct)) + ct)
        await self.w.drain()

    async def send_json(self, obj):
        await self.send(K_JSON, json.dumps(obj, separators=(",", ":")).encode())

    async def recv(self):
        ct = await read_frame(self.r, self.timeout)
        try:
            pt = self.rx.decrypt(b"\0\0\0\0" + struct.pack(">Q", self.rx_ctr), ct, None)
        except InvalidTag:
            raise StreamError("bad frame")
        self.rx_ctr += 1
        if not pt:
            raise StreamError("empty frame")
        return pt[0], pt[1:]

    async def recv_json(self):
        kind, payload = await self.recv()
        if kind != K_JSON:
            raise StreamError("expected JSON")
        try:
            obj = json.loads(payload)
        except (ValueError, RecursionError):
            raise StreamError("bad JSON")
        if not isinstance(obj, dict):
            raise StreamError("bad JSON")
        return obj

    async def send_data(self, chunks):
        for chunk in chunks:
            await self.send(K_DATA, chunk)
        await self.send(K_END)

    async def recv_data(self, limit, sink=None):
        """Receives data frames until K_END. Returns bytes (sink None) or the byte count."""
        parts, total = [], 0
        while True:
            kind, payload = await self.recv()
            if kind == K_END:
                break
            if kind != K_DATA:
                raise StreamError("expected data")
            total += len(payload)
            if total > limit:
                raise StreamError("too much data")
            if sink is None:
                parts.append(payload)
            else:
                sink(payload)
        return b"".join(parts) if sink is None else total


async def read_frame(reader, timeout):
    head = await asyncio.wait_for(reader.readexactly(4), timeout)
    n = struct.unpack(">I", head)[0]
    if not 0 < n <= MAX_FRAME:
        raise StreamError("bad frame length")
    return await asyncio.wait_for(reader.readexactly(n), timeout)


def plain_frame(obj):
    data = crypto.MAGIC + bytes([crypto.T_JSON]) + json.dumps(obj, separators=(",", ":")).encode()
    return struct.pack(">I", len(data)) + data


def parse_plain(frame):
    if frame[:4] != crypto.MAGIC + bytes([crypto.T_JSON]):
        return None
    try:
        obj = json.loads(frame[4:])
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


async def server_handshake(reader, writer, store, timeout=10):
    """Pi side. Returns (peer, Channel) or raises StreamError (caller just closes)."""
    obj = parse_plain(await read_frame(reader, timeout))
    if not obj or obj.get("t") != "st_init":
        raise StreamError("not a PiLink stream")
    pc_id, to = b64d(obj.get("from"), 16), b64d(obj.get("to"), 16)
    eph, n_pc, sig = b64d(obj.get("eph"), 32), b64d(obj.get("n"), 16), b64d(obj.get("sig"), 64)
    if not (pc_id and to and eph and n_pc and sig) or to != store.id:
        raise StreamError("bad init")
    peer = store.peers.get(pc_id)
    init = st_init_bytes(pc_id, store.id, eph, n_pc)
    if not peer or not crypto.ed_verify(peer.id_pub, sig, init):
        raise StreamError("unknown device or bad signature")
    priv = crypto.x_generate()
    eph_pi = crypto.pub_bytes(priv)
    n_pi, sid = secrets.token_bytes(16), secrets.token_bytes(8)
    try:
        shared = crypto.x25519(priv, eph)
    except ValueError:
        raise StreamError("bad key")
    k_pc2pi, k_pi2pc = st_keys(shared, n_pc, n_pi, pc_id, store.id, sid)
    resp_sig = store.identity.sign(st_resp_bytes(init, store.id, eph_pi, n_pi, sid))
    writer.write(plain_frame({"t": "st_resp", "from": b64e(store.id), "eph": b64e(eph_pi),
                              "n": b64e(n_pi), "sid": b64e(sid), "sig": b64e(resp_sig)}))
    await writer.drain()
    return peer, Channel(reader, writer, k_pi2pc, k_pc2pi)


async def client_handshake(reader, writer, store, pi, timeout=10):
    """PC side (reference client and tests)."""
    priv = crypto.x_generate()
    eph = crypto.pub_bytes(priv)
    n_pc = secrets.token_bytes(16)
    init = st_init_bytes(store.id, pi.id, eph, n_pc)
    writer.write(plain_frame({"t": "st_init", "from": b64e(store.id), "to": b64e(pi.id), "eph": b64e(eph),
                              "n": b64e(n_pc), "sig": b64e(store.identity.sign(init))}))
    await writer.drain()
    obj = parse_plain(await read_frame(reader, timeout))
    if not obj or obj.get("t") != "st_resp" or b64d(obj.get("from"), 16) != pi.id:
        raise StreamError("bad response")
    eph_pi, n_pi, sid, sig = (b64d(obj.get("eph"), 32), b64d(obj.get("n"), 16),
                              b64d(obj.get("sid"), 8), b64d(obj.get("sig"), 64))
    if not (eph_pi and n_pi and sid and sig) or \
            not crypto.ed_verify(pi.id_pub, sig, st_resp_bytes(init, pi.id, eph_pi, n_pi, sid)):
        raise StreamError("bad Pi signature")
    k_pc2pi, k_pi2pc = st_keys(crypto.x25519(priv, eph_pi), n_pc, n_pi, store.id, pi.id, sid)
    return Channel(reader, writer, k_pc2pi, k_pi2pc)
