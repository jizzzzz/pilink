import unittest

from pilink import crypto, screen, wire
from pilink.injector import Injector
from pilink.wire import InputState


class Rec:
    def __init__(self):
        self.ev = []

    def key(self, c, v):
        self.ev.append(("key", c, v))

    def button(self, c, v):
        self.ev.append(("btn", c, v))

    def move(self, x, y):
        self.ev.append(("move", x, y))

    def wheel(self, v, h):
        self.ev.append(("wheel", v, h))

    def flush(self):
        pass

    def close(self):
        self.ev.append(("close",))


class CryptoTests(unittest.TestCase):
    def test_session_roundtrip_and_replay(self):
        a = crypto.Session(b"12345678", b"k" * 32, b"j" * 32)
        b = crypto.Session(b"12345678", b"j" * 32, b"k" * 32)
        p1, p2 = a.seal(b"one"), a.seal(b"two")
        self.assertEqual(b.open(p2), b"two")
        self.assertEqual(b.open(p1), b"one")         # out of order inside the window is fine
        self.assertIsNone(b.open(p1))                # replay
        self.assertIsNone(b.open(p2))
        bad = bytearray(a.seal(b"three"))
        bad[-1] ^= 1
        self.assertIsNone(b.open(bytes(bad)))        # tampered
        hdr = bytearray(a.seal(b"four"))
        hdr[13] ^= 1                                 # counter is authenticated (AAD)
        self.assertIsNone(b.open(bytes(hdr)))

    def test_replay_window_limit(self):
        a = crypto.Session(b"s" * 8, b"k" * 32, b"j" * 32)
        b = crypto.Session(b"s" * 8, b"j" * 32, b"k" * 32)
        old = a.seal(b"old")
        for _ in range(crypto.REPLAY_WINDOW + 1):
            self.assertIsNotNone(b.open(a.seal(b"x")))
        self.assertIsNone(b.open(old))               # too old now

    def test_low_order_point_rejected(self):
        with self.assertRaises(ValueError):
            crypto.x25519(crypto.x_generate(), bytes(32))

    def test_fingerprint_format(self):
        fp = crypto.fingerprint(b"\x00" * 32)
        self.assertRegex(fp, r"^[0-9A-F]{4}(-[0-9A-F]{4}){3}$")


class WireTests(unittest.TestCase):
    def test_input_roundtrip(self):
        st = InputState(True, 65535, 12, -5, 2**31 + 7, 0b10101, [(1, 30, 1), (2, 30, 0)], [42, 29])
        back = InputState.unpack(st.pack())
        self.assertEqual((back.active, back.x, back.y, back.wheel_v, back.buttons, back.events, back.down),
                         (True, 65535, 12, -5, 0b10101, [(1, 30, 1), (2, 30, 0)], [42, 29]))
        self.assertEqual(back.wheel_h, -(2**31) + 7)

    def test_input_malformed(self):
        good = InputState(True, 1, 2, events=[(1, 30, 1)], down=[30]).pack()
        self.assertIsNone(InputState.unpack(good[:-1]))
        self.assertIsNone(InputState.unpack(good + b"\0"))
        bad_value = bytearray(good)
        bad_value[16 + 6] = 2
        self.assertIsNone(InputState.unpack(bytes(bad_value)))
        too_many = bytearray(good)
        too_many[15] = 9
        self.assertIsNone(InputState.unpack(bytes(too_many)))

    def test_classify(self):
        self.assertEqual(wire.classify(wire.pack_json({"t": "x"}))[0], "json")
        self.assertEqual(wire.classify(b"PL1\x01[1]"), (None, None))
        self.assertEqual(wire.classify(b"XX1\x01{}"), (None, None))
        self.assertEqual(wire.classify(b"PL1\x10" + b"\0" * 40)[0], "sealed")
        self.assertIsNone(wire.b64d("!!", 4))
        self.assertIsNone(wire.b64d(wire.b64e(b"abc"), 4))

    def test_delta32_wraps(self):
        self.assertEqual(wire.delta32(-(2**31), 2**31 - 1), 1)


class InjectorTests(unittest.TestCase):
    def test_lost_packet_keeps_keystroke(self):
        rec = Rec()
        inj = Injector(rec)
        inj.apply(InputState(True, 0, 0))                     # first packet of the share
        # packet with seq 1 (A down) lost; next packet repeats it with seq 2 (A up)
        inj.apply(InputState(True, 0, 0, events=[(1, 30, 1), (2, 30, 0)], down=[]))
        self.assertEqual([e for e in rec.ev if e[0] == "key"], [("key", 30, 1), ("key", 30, 0)])
        rec.ev.clear()
        inj.apply(InputState(True, 0, 0, events=[(1, 30, 1), (2, 30, 0)], down=[]))   # duplicate
        self.assertEqual([e for e in rec.ev if e[0] == "key"], [])

    def test_snapshot_reconciles_and_inactive_releases(self):
        rec = Rec()
        inj = Injector(rec)
        inj.apply(InputState(True, 5, 5, buttons=1, down=[29]))      # ctrl held, events lost
        self.assertIn(("key", 29, 1), rec.ev)
        self.assertIn(("btn", 0x110, 1), rec.ev)
        rec.ev.clear()
        inj.apply(InputState(False))
        self.assertEqual(sorted(rec.ev), [("btn", 0x110, 0), ("key", 29, 0)])

    def test_first_packet_history_is_not_replayed(self):
        rec = Rec()
        inj = Injector(rec)
        # keystrokes from an earlier share still sit in the PC's 8-event history
        inj.apply(InputState(True, 0, 0, events=[(41, 28, 1), (42, 28, 0)], down=[]))
        self.assertEqual([e for e in rec.ev if e[0] == "key"], [])
        inj.apply(InputState(True, 0, 0, events=[(41, 28, 1), (42, 28, 0), (43, 30, 1)], down=[30]))
        self.assertEqual([e for e in rec.ev if e[0] == "key"], [("key", 30, 1)])

    def test_resume_applies_only_new_events(self):
        rec = Rec()
        inj = Injector(rec)
        inj.reset_stream("b1")
        inj.resume("b1", 42)
        inj.apply(InputState(True, 0, 0, events=[(41, 28, 1), (42, 28, 0), (43, 30, 1), (44, 30, 0)]))
        self.assertEqual([e for e in rec.ev if e[0] == "key"], [("key", 30, 1), ("key", 30, 0)])

    def test_keys_typed_on_pc_are_not_replayed(self):
        rec = Rec()
        inj = Injector(rec)
        inj.apply(InputState(True, 0, 0))
        inj.apply(InputState(False, events=[(1, 30, 1), (2, 30, 0)]))      # typed on the PC
        rec.ev.clear()
        inj.apply(InputState(True, 0, 0, events=[(1, 30, 1), (2, 30, 0)]))
        self.assertEqual([e for e in rec.ev if e[0] == "key"], [])

    def test_wheel_on_pc_is_not_replayed(self):
        rec = Rec()
        inj = Injector(rec)
        inj.apply(InputState(True, wheel_v=0))
        inj.apply(InputState(False, wheel_v=-1200))
        inj.apply(InputState(True, wheel_v=-1200))
        self.assertFalse([e for e in rec.ev if e[0] == "wheel"])

    def test_new_instance_events_apply(self):
        rec = Rec()
        inj = Injector(rec)
        inj.reset_stream("b1")
        inj.apply(InputState(True, 0, 0))
        inj.reset_stream("b2", fresh=True)
        inj.apply(InputState(True, 0, 0, events=[(1, 30, 1), (2, 30, 0)]))
        self.assertEqual([e for e in rec.ev if e[0] == "key"], [("key", 30, 1), ("key", 30, 0)])

    def test_wheel_uses_running_total(self):
        rec = Rec()
        inj = Injector(rec)
        inj.apply(InputState(True, wheel_v=2**31 - 60))
        inj.apply(InputState(True, wheel_v=-(2**31) + 60))
        self.assertIn(("wheel", 120, 0), rec.ev)

    def test_new_boot_resets_sequence(self):
        rec = Rec()
        inj = Injector(rec)
        inj.reset_stream("a")
        inj.apply(InputState(True, events=[(500, 30, 1), (501, 30, 0)]))
        inj.reset_stream("b")
        rec.ev.clear()
        inj.apply(InputState(True, events=[(1, 31, 1)], down=[31]))
        self.assertEqual([e for e in rec.ev if e[0] == "key"], [("key", 31, 1)])


class ScreenTests(unittest.TestCase):
    def test_wlr_randr_two_outputs(self):
        text = """HDMI-A-1 "LG"
  Enabled: yes
  Modes:
    1920x1080 px, 60.000000 Hz
    3840x2160 px, 60.000000 Hz (preferred, current)
  Position: 0,0
  Transform: normal
  Scale: 2.000000
HDMI-A-2 "Other"
  Enabled: yes
  Modes:
    1080x1920 px, 60.000000 Hz (current)
  Position: 1920,0
  Transform: 90
  Scale: 1.000000
DSI-1 "off"
  Enabled: no
  Modes:
    800x480 px, 60.000000 Hz (current)
  Position: 9000,0
"""
        self.assertEqual(screen.parse_wlr_randr(text), (1920 + 1920, 1080))


if __name__ == "__main__":
    unittest.main()
