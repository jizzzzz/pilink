"""PiLink cryptography: every derivation from the protocol spec in one place.

Primitives: X25519, Ed25519, SHA-256, HMAC-SHA256, HKDF-SHA256, ChaCha20-Poly1305.
All come from the `cryptography` package already present on Raspberry Pi OS / Debian.
"""
import hashlib
import hmac
import struct

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"PL1"
T_JSON = 0x01
T_SEALED = 0x10
HEADER_LEN = 20          # MAGIC(3) + type(1) + sid(8) + ctr(8)
REPLAY_WINDOW = 1024
REKEY_PACKETS = 1 << 20

_RAW = serialization.Encoding.Raw
_RAWPUB = serialization.PublicFormat.Raw
_RAWPRIV = serialization.PrivateFormat.Raw
_NOENC = serialization.NoEncryption()


def H(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def mac(key, *parts):
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def mac_ok(expected, got):
    return isinstance(got, bytes) and hmac.compare_digest(expected, got)


def hkdf(ikm, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


# ---- keys -----------------------------------------------------------------

def ed_generate():
    return Ed25519PrivateKey.generate()


def ed_from_bytes(raw):
    return Ed25519PrivateKey.from_private_bytes(raw)


def ed_private_bytes(key):
    return key.private_bytes(_RAW, _RAWPRIV, _NOENC)


def pub_bytes(key):
    return key.public_key().public_bytes(_RAW, _RAWPUB)


def ed_verify(pub, sig, data):
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, data)
        return True
    except (InvalidSignature, ValueError):
        return False


def x_generate():
    return X25519PrivateKey.generate()


def x_from_bytes(raw):
    return X25519PrivateKey.from_private_bytes(raw)


def x25519(priv, peer_pub):
    """Raises ValueError for malformed or low-order peer keys (all-zero result)."""
    shared = priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    if shared == bytes(32):
        raise ValueError("low-order X25519 point")
    return shared


def device_id(id_pub):
    return H(id_pub)[:16]


# ---- discovery -------------------------------------------------------------

def disc_tag(dk, nonce):
    return mac(dk, b"PILINK-DISC1", nonce)[:16]


def disc_rtag(dk, nonce):
    return mac(dk, b"PILINK-DISC1-R", nonce)[:16]


# ---- pairing ---------------------------------------------------------------

def pair_commit(id_pub_pc, eph_pub_pc, rand_pc):
    return H(b"PILINK-COMMIT1", id_pub_pc, eph_pub_pc, rand_pc)


def pair_transcript(id_pub_pc, eph_pub_pc, rand_pc, id_pub_pi, eph_pub_pi, rand_pi):
    return H(b"PILINK-PAIR1", id_pub_pc, eph_pub_pc, rand_pc, id_pub_pi, eph_pub_pi, rand_pi)


def pair_keys(shared, T):
    """Returns (k_confirm, dk)."""
    okm = hkdf(shared, T, b"PILINK pair keys", 64)
    return okm[:32], okm[32:]


def pair_proof(k_confirm, side, T, code):
    """side is b"PC" or b"PI"; code is the 4 ASCII digits."""
    return mac(k_confirm, side, T, code.encode("ascii"))


def pair_confirm(k_confirm, side, T):
    """side is b"OK-PC" or b"OK-PI"."""
    return mac(k_confirm, side, T)


def fingerprint_bytes(T):
    return H(b"PILINK-FP1", T)[:8]


def fingerprint(T):
    h = fingerprint_bytes(T).hex().upper()
    return "-".join(h[i:i + 4] for i in range(0, 16, 4))


# ---- session handshake -----------------------------------------------------

def hs_init_bytes(pc_id, pi_id, eph_pc, n_pc):
    return b"PILINK-HS1-INIT" + pc_id + pi_id + eph_pc + n_pc


def hs_resp_bytes(init_bytes, pi_id, eph_pi, n_pi, sid):
    return b"PILINK-HS1-RESP" + H(init_bytes) + pi_id + eph_pi + n_pi + sid


def session_keys(shared, n_pc, n_pi, pc_id, pi_id, sid):
    """Returns (k_pc2pi, k_pi2pc)."""
    okm = hkdf(shared, n_pc + n_pi, b"PILINK session v1" + pc_id + pi_id + sid, 64)
    return okm[:32], okm[32:]


class Session:
    """One direction pair of ChaCha20-Poly1305 keys with counters and a replay window."""

    __slots__ = ("sid", "_tx", "_rx", "send_ctr", "_rx_top", "_rx_bits")

    def __init__(self, sid, send_key, recv_key):
        self.sid = sid
        self._tx = ChaCha20Poly1305(send_key)
        self._rx = ChaCha20Poly1305(recv_key)
        self.send_ctr = 0
        self._rx_top = -1     # highest counter accepted
        self._rx_bits = 0     # bit i set => counter (_rx_top - i) seen

    def seal(self, inner):
        ctr = self.send_ctr
        self.send_ctr += 1
        header = MAGIC + bytes([T_SEALED]) + self.sid + struct.pack(">Q", ctr)
        return header + self._tx.encrypt(b"\0\0\0\0" + header[12:], inner, header)

    def open(self, datagram):
        """Returns the inner plaintext, or None if it fails authentication or is a replay."""
        if len(datagram) < HEADER_LEN + 16:
            return None
        header = datagram[:HEADER_LEN]
        ctr = struct.unpack(">Q", header[12:])[0]
        top = self._rx_top
        if ctr <= top - REPLAY_WINDOW:
            return None
        if ctr <= top and (self._rx_bits >> (top - ctr)) & 1:
            return None
        try:
            inner = self._rx.decrypt(b"\0\0\0\0" + header[12:], datagram[HEADER_LEN:], header)
        except InvalidTag:
            return None
        if ctr > top:
            shift = ctr - top
            self._rx_bits = ((self._rx_bits << shift) | 1) & ((1 << REPLAY_WINDOW) - 1) if shift < REPLAY_WINDOW else 1
            self._rx_top = ctr
        else:
            self._rx_bits |= 1 << (top - ctr)
        return inner
