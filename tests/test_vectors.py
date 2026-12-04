"""The published test vectors must keep matching the implementation."""
import json
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import gen_vectors  # noqa: E402

from pilink import crypto  # noqa: E402
from pilink.wire import InputState  # noqa: E402


class Vectors(unittest.TestCase):
    def test_published_vectors_match(self):
        with open(os.path.join(ROOT, "docs", "test-vectors.json")) as f:
            self.assertEqual(json.load(f), gen_vectors.build())

    def test_receiver_opens_published_packets(self):
        with open(os.path.join(ROOT, "docs", "test-vectors.json")) as f:
            v = json.load(f)
        hs, pk = v["handshake"], v["packets"]
        rx = crypto.Session(bytes.fromhex(v["inputs"]["sid"]), bytes.fromhex(hs["k_pi2pc"]),
                            bytes.fromhex(hs["k_pc2pi"]))
        self.assertEqual(rx.open(bytes.fromhex(pk["pc_to_pi_ctr0_ping"])), b"\x02")
        st = InputState.unpack(rx.open(bytes.fromhex(pk["pc_to_pi_ctr1_input"])))
        self.assertEqual((st.x, st.wheel_h, st.events, st.down), (32768, -240, [(7, 30, 1), (8, 30, 0)], [42]))
        self.assertTrue(crypto.ed_verify(bytes.fromhex(v["identity"]["pc_id_pub"]), bytes.fromhex(hs["init_sig"]),
                                         bytes.fromhex(hs["init_signed_bytes"])))


if __name__ == "__main__":
    unittest.main()
