#!/usr/bin/env python3
"""Writes docs/test-vectors.json: fixed inputs and every value a client must reproduce."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from pilink import crypto, wire  # noqa: E402
from pilink.wire import InputState  # noqa: E402
from pilink.stream import st_init_bytes, st_keys, st_resp_bytes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # noqa: E402
import struct  # noqa: E402


def key(n):
    return bytes([n]) * 32


def build():
    pc_id_priv, pi_id_priv = crypto.ed_from_bytes(key(0x11)), crypto.ed_from_bytes(key(0x22))
    pc_eph, pi_eph = crypto.x_from_bytes(key(0x33)), crypto.x_from_bytes(key(0x44))
    pc_id_pub, pi_id_pub = crypto.pub_bytes(pc_id_priv), crypto.pub_bytes(pi_id_priv)
    pc_eph_pub, pi_eph_pub = crypto.pub_bytes(pc_eph), crypto.pub_bytes(pi_eph)
    rand_pc, rand_pi, code = bytes(range(16)), bytes(range(16, 32)), "0427"
    pc_id, pi_id = crypto.device_id(pc_id_pub), crypto.device_id(pi_id_pub)

    commit = crypto.pair_commit(pc_id_pub, pc_eph_pub, rand_pc)
    T = crypto.pair_transcript(pc_id_pub, pc_eph_pub, rand_pc, pi_id_pub, pi_eph_pub, rand_pi)
    shared = crypto.x25519(pc_eph, pi_eph_pub)
    k_confirm, dk = crypto.pair_keys(shared, T)
    nonce = bytes([0xA5]) * 16

    hs_eph_pc, hs_eph_pi = crypto.x_from_bytes(key(0x55)), crypto.x_from_bytes(key(0x66))
    n_pc, n_pi, sid = bytes([0x77]) * 16, bytes([0x88]) * 16, bytes([0x99]) * 8
    init = crypto.hs_init_bytes(pc_id, pi_id, crypto.pub_bytes(hs_eph_pc), n_pc)
    resp = crypto.hs_resp_bytes(init, pi_id, crypto.pub_bytes(hs_eph_pi), n_pi, sid)
    hs_shared = crypto.x25519(hs_eph_pc, crypto.pub_bytes(hs_eph_pi))
    k_pc2pi, k_pi2pc = crypto.session_keys(hs_shared, n_pc, n_pi, pc_id, pi_id, sid)
    sess = crypto.Session(sid, k_pc2pi, k_pi2pc)
    inp = InputState(True, 32768, 16384, 120, -240, 0b00001, [(7, 30, 1), (8, 30, 0)], [42])
    ping0 = sess.seal(bytes([wire.IN_PING]))
    input1 = sess.seal(inp.pack())
    ctrl2 = sess.seal(wire.control({"t": "share_accept", "id": 1}))

    st_eph_pc, st_eph_pi = crypto.x_from_bytes(key(0x5A)), crypto.x_from_bytes(key(0x6A))
    st_n_pc, st_n_pi, st_sid = bytes([0x7A]) * 16, bytes([0x8A]) * 16, bytes([0x9A]) * 8
    st_init = st_init_bytes(pc_id, pi_id, crypto.pub_bytes(st_eph_pc), st_n_pc)
    st_resp = st_resp_bytes(st_init, pi_id, crypto.pub_bytes(st_eph_pi), st_n_pi, st_sid)
    st_shared = crypto.x25519(st_eph_pc, crypto.pub_bytes(st_eph_pi))
    st_pc2pi, st_pi2pc = st_keys(st_shared, st_n_pc, st_n_pi, pc_id, pi_id, st_sid)
    req = b"\x01" + b'{"op":"clip_pull","cid":"x:1"}'
    frame0 = ChaCha20Poly1305(st_pc2pi).encrypt(b"\0" * 4 + struct.pack(">Q", 0), req, None)

    h = bytes.hex
    out = {
        "note": "All binary values are lowercase hex here (Base64 on the wire). Keys are raw 32-byte forms.",
        "inputs": {
            "pc_identity_ed25519_private": h(key(0x11)), "pi_identity_ed25519_private": h(key(0x22)),
            "pc_pair_x25519_private": h(key(0x33)), "pi_pair_x25519_private": h(key(0x44)),
            "rand_pc": h(rand_pc), "rand_pi": h(rand_pi), "code": code, "discover_nonce": h(nonce),
            "hs_pc_x25519_private": h(key(0x55)), "hs_pi_x25519_private": h(key(0x66)),
            "n_pc": h(n_pc), "n_pi": h(n_pi), "sid": h(sid),
        },
        "identity": {"pc_id_pub": h(pc_id_pub), "pi_id_pub": h(pi_id_pub),
                     "pc_device_id": h(pc_id), "pi_device_id": h(pi_id)},
        "pairing": {
            "pc_eph_pub": h(pc_eph_pub), "pi_eph_pub": h(pi_eph_pub), "commit": h(commit),
            "T": h(T), "shared": h(shared), "k_confirm": h(k_confirm), "dk": h(dk),
            "proof_pc": h(crypto.pair_proof(k_confirm, b"PC", T, code)),
            "proof_pi": h(crypto.pair_proof(k_confirm, b"PI", T, code)),
            "confirm_pc": h(crypto.pair_confirm(k_confirm, b"OK-PC", T)),
            "confirm_pi": h(crypto.pair_confirm(k_confirm, b"OK-PI", T)),
            "fingerprint": crypto.fingerprint(T),
        },
        "discovery": {"tag": h(crypto.disc_tag(dk, nonce)), "rtag": h(crypto.disc_rtag(dk, nonce))},
        "handshake": {
            "hs_pc_eph_pub": h(crypto.pub_bytes(hs_eph_pc)), "hs_pi_eph_pub": h(crypto.pub_bytes(hs_eph_pi)),
            "init_signed_bytes": h(init), "init_sig": h(pc_id_priv.sign(init)),
            "resp_signed_bytes": h(resp), "resp_sig": h(pi_id_priv.sign(resp)),
            "shared": h(hs_shared), "k_pc2pi": h(k_pc2pi), "k_pi2pc": h(k_pi2pc),
        },
        "stream": {
            "st_pc_x25519_private": h(key(0x5A)), "st_pi_x25519_private": h(key(0x6A)),
            "n_pc": h(st_n_pc), "n_pi": h(st_n_pi), "sid": h(st_sid),
            "init_signed_bytes": h(st_init), "init_sig": h(pc_id_priv.sign(st_init)),
            "resp_signed_bytes": h(st_resp), "resp_sig": h(pi_id_priv.sign(st_resp)),
            "k_pc2pi": h(st_pc2pi), "k_pi2pc": h(st_pi2pc),
            "frame0_plaintext": h(req),
            "frame0_on_wire": h(struct.pack(">I", len(frame0)) + frame0),
        },
        "packets": {
            "input_plaintext": h(inp.pack()),
            "input_fields": {"active": True, "x": 32768, "y": 16384, "wheel_v_total": 120,
                             "wheel_h_total": -240, "buttons": 1,
                             "events": [[7, 30, 1], [8, 30, 0]], "down": [42]},
            "pc_to_pi_ctr0_ping": h(ping0), "pc_to_pi_ctr1_input": h(input1),
            "pc_to_pi_ctr2_control": h(ctrl2),
            "control_ctr2_plaintext": h(wire.control({"t": "share_accept", "id": 1})),
        },
    }
    return out


def main():
    out = build()
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "test-vectors.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print("wrote", os.path.normpath(path))


if __name__ == "__main__":
    main()
