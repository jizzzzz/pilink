"""Per-PC permissions, the settings lock, and the settings file itself."""
import json
import os
import tempfile
import unittest

from pilink.settings import Settings, nearest_ground

from test_e2e import Harness


class SettingsFile(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(prefix="pilink-settings-"), "settings.json")
        self.s = Settings(self.path)

    def test_defaults_allow_everything(self):
        self.assertTrue(all(self.s.perms("ab" * 16).values()))
        self.assertEqual(self.s.button(), (True, 17))
        self.assertFalse(self.s.locked)
        self.assertTrue(self.s.check_password(None))          # no lock: anything passes

    def test_perms_saved_private_and_forgotten(self):
        self.s.set_perm(b"\x01" * 16, "clipboard", False)
        self.assertFalse(self.s.allowed(b"\x01" * 16, "clipboard"))
        self.assertTrue(self.s.allowed(b"\x01" * 16, "input"))
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        again = Settings(self.path)
        self.assertFalse(again.allowed("01" * 16, "clipboard"))
        self.s.forget_peer(b"\x01" * 16)
        self.assertTrue(Settings(self.path).allowed("01" * 16, "clipboard"))
        with self.assertRaises(ValueError):
            self.s.set_perm("x", "root", True)

    def test_password(self):
        self.s.set_password("tulip-42")
        self.assertTrue(self.s.locked)
        self.assertTrue(self.s.check_password("tulip-42"))
        self.assertFalse(self.s.check_password("tulip-43"))
        self.assertFalse(self.s.check_password(""))
        with open(self.path) as f:
            self.assertNotIn("tulip", f.read())
        self.s.set_password(None)
        self.assertFalse(self.s.locked)

    def test_bad_file_falls_back_to_defaults(self):
        with open(self.path, "w") as f:
            f.write("{not json")
        self.assertTrue(Settings(self.path).allowed("aa", "input"))

    def test_ground_pin(self):
        self.assertIn(nearest_ground(11), (9, 14))
        self.assertEqual(nearest_ground(40), 39)


class Permissions(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.c = self.h.client()
        self.peer, _ = self.h.pair(self.c)
        self.assertTrue(self.c.connect(self.peer, self.h.addr))
        self.c.poll(0.2)
        self.pid = self.h.call(lambda: next(iter(self.h.d.store.peers)))

    def tearDown(self):
        self.h.close()

    def deny(self, perm):
        self.h.call(self.h.d.settings.set_perm, self.pid, perm, False)

    def share(self):
        self.c.send_ctrl({"t": "share_request"})
        self.c.poll(0.2)

    def test_input_denied_refuses_sharing(self):
        self.deny("input")
        self.share()
        self.assertEqual(self.h.d.share, "off")
        self.assertIsNotNone(self.c.wait_for("share_stop", 1))

    def test_input_switched_off_while_sharing_stops_it(self):
        self.share()
        self.assertEqual(self.h.d.share, "on")
        self.deny("input")
        from pilink import wire
        self.c.send_input(wire.InputState(active=True, x=10, y=10))
        self.c.poll(0.3)
        self.assertEqual(self.h.d.share, "off")

    def test_clipboard_denied(self):
        self.deny("clipboard")
        self.share()
        self.h.call(self.h.d._on_local_clip, "secret")
        self.assertIsNone(self.c.wait_for("clip", 0.4))
        self.c.send_ctrl({"t": "clip", "cid": "pc:1", "text": "x"})
        self.c.poll(0.2)
        self.assertEqual(self.h.clip.set_calls, [])
        reply, _, _ = self.c.stream({"op": "clip_push", "len": 1}, send=b"z")
        self.assertEqual(reply, {"ok": False, "error": "not allowed"})

    def test_files_in_denied(self):
        self.deny("files_in")
        reply, _, _ = self.c.stream({"op": "file_push", "name": "a.txt", "size": 3}, send=b"abc")
        self.assertFalse(reply["ok"])
        self.assertEqual(os.listdir(self.h.downloads), [])

    def test_files_out_denied(self):
        self.deny("files_out")
        path = os.path.join(self.h.tmp, "r.txt")
        with open(path, "w") as f:
            f.write("abc")
        r = self.h.call(self.h.d.command, {"cmd": "send", "paths": [path]})
        self.assertTrue(r["ok"])
        self.assertIsNone(self.c.wait_for("file_offer", 0.5))
        oid = next(iter(self.h.d.offers.items))
        reply, _, _ = self.c.stream({"op": "file_pull", "fid": oid}, recv_limit=10)
        self.assertFalse(reply["ok"])

    def test_gesture_commands_and_gestures(self):
        marker = os.path.join(self.h.tmp, "ran")
        with open(os.path.join(self.h.d.store.dir, "gestures.json"), "w") as f:
            json.dump({"monitor_toggle": {"run": ["touch", marker], "anytime": True}}, f)
        self.deny("commands")
        self.c.send_ctrl({"t": "gesture", "g": "monitor_toggle"})
        self.c.poll(0.4)
        self.assertFalse(os.path.exists(marker))
        self.h.call(self.h.d.settings.set_perm, self.pid, "commands", True)
        self.deny("gestures")
        self.c.send_ctrl({"t": "gesture", "g": "monitor_toggle"})
        self.c.poll(0.4)
        self.assertFalse(os.path.exists(marker))
        self.h.call(self.h.d.settings.set_perm, self.pid, "gestures", True)
        self.c.send_ctrl({"t": "gesture", "g": "monitor_toggle"})
        self.c.poll(0.4)
        self.assertTrue(os.path.exists(marker))

    def test_lock_guards_pair_remove_reset_and_first_setup(self):
        self.h.call(self.h.d.settings.set_password, "s3cret")
        for cmd in ({"cmd": "pair"}, {"cmd": "reset"}, {"cmd": "remove", "id": self.pid.hex()}):
            r = self.h.call(self.h.d.command, cmd)
            self.assertEqual((r["ok"], r.get("locked")), (False, True), cmd)
            r = self.h.call(self.h.d.command, dict(cmd, password="wrong"))
            self.assertFalse(r["ok"])
        self.assertTrue(self.h.call(self.h.d.command, {"cmd": "status"})["settings_locked"])
        r = self.h.call(self.h.d.command, {"cmd": "remove", "id": self.pid.hex(), "password": "s3cret"})
        self.assertTrue(r["ok"])
        # no PC paired and locked: pairing does not open by itself
        self.assertFalse(self.h.call(self.h.d.pairing_open))
        r = self.h.call(self.h.d.command, {"cmd": "pair", "password": "s3cret"})
        self.assertTrue(r["ok"] and r["pairing_open"])

    def test_remove_forgets_permissions(self):
        self.deny("clipboard")
        self.h.call(self.h.d.command, {"cmd": "remove", "id": self.pid.hex()})
        self.assertTrue(self.h.call(self.h.d.settings.allowed, self.pid, "clipboard"))


if __name__ == "__main__":
    unittest.main()
