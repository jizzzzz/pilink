"""Clipboard, file transfer, gestures and the encrypted stream channel."""
import json
import os
import time
import unittest

from pilink.client import Client
from pilink.stream import StreamError
from pilink.transfers import safe_name

from test_e2e import Harness


class Extras(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.c = self.h.client()
        peer, _ = self.h.pair(self.c)
        self.assertTrue(self.c.connect(peer, self.h.addr))
        self.c.poll(0.2)

    def tearDown(self):
        self.h.close()

    def share(self):
        self.c.send_ctrl({"t": "share_request"})
        self.c.poll(0.2)
        self.assertEqual(self.h.d.share, "on")

    def test_sharing_flag_file_and_clipboard_watcher(self):
        flag = os.path.join(self.h.tmp, "pilink.sharing")
        self.assertFalse(os.path.exists(flag))
        self.share()
        self.assertTrue(os.path.exists(flag))
        self.assertTrue(self.h.clip.running)
        self.h.call(self.h.d.stop_share)
        self.assertFalse(os.path.exists(flag))
        self.assertFalse(self.h.clip.running)

    def test_clipboard_small_both_ways(self):
        self.share()
        self.h.call(self.h.d._on_local_clip, "hello from the Pi")
        msg = self.c.wait_for("clip")
        self.assertEqual(msg["text"], "hello from the Pi")
        self.c.send_ctrl({"t": "clip", "cid": "pc:1", "text": "from the PC"})
        self.c.poll(0.2)
        self.assertEqual(self.h.clip.set_calls, ["from the PC"])

    def test_clipboard_large_both_ways(self):
        self.share()
        big = "x" * 5000 + "é"
        self.h.call(self.h.d._on_local_clip, big)
        msg = self.c.wait_for("clip")
        self.assertNotIn("text", msg)
        self.assertEqual(msg["len"], len(big.encode()))
        reply, data, _ = self.c.stream({"op": "clip_pull", "cid": msg["cid"]}, recv_limit=1 << 20)
        self.assertTrue(reply["ok"])
        self.assertEqual(data.decode(), big)
        reply, _, final = self.c.stream({"op": "clip_push", "len": 3000}, send=("y" * 3000).encode())
        self.assertTrue(reply["ok"] and final["ok"])
        self.assertEqual(self.h.clip.set_calls[-1], "y" * 3000)

    def test_clipboard_ignored_when_not_sharing(self):
        self.h.call(self.h.d._on_local_clip, "secret")
        self.c.poll(0.3)
        self.assertIsNone(self.c.wait_for("clip", 0.3))
        self.c.send_ctrl({"t": "clip", "cid": "pc:1", "text": "x"})
        self.c.poll(0.2)
        self.assertEqual(self.h.clip.set_calls, [])
        reply, _, _ = self.c.stream({"op": "clip_push", "len": 1}, send=b"z")
        self.assertFalse(reply["ok"])

    def test_send_file_to_pc(self):
        path = os.path.join(self.h.tmp, "report.bin")
        payload = os.urandom(200_000)
        with open(path, "wb") as f:
            f.write(payload)
        r = self.h.call(self.h.d.command, {"cmd": "send", "paths": [path]})
        self.assertTrue(r["ok"] and r["connected"])
        offer = self.c.wait_for("file_offer")
        self.assertEqual((offer["name"], offer["size"]), ("report.bin", len(payload)))
        reply, data, _ = self.c.stream({"op": "file_pull", "fid": offer["fid"]}, recv_limit=offer["size"])
        self.assertEqual(data, payload)
        self.c.send_ctrl({"t": "file_result", "fid": offer["fid"], "status": "done"})
        self.c.poll(0.2)
        self.assertEqual(self.h.d.offers.items, {})
        reply, _, _ = self.c.stream({"op": "file_pull", "fid": offer["fid"]}, recv_limit=10)
        self.assertFalse(reply["ok"])                      # gone after done

    def test_offer_survives_restart_and_changed_file_is_dropped(self):
        path = os.path.join(self.h.tmp, "a.txt")
        with open(path, "w") as f:
            f.write("abc")
        self.h.call(self.h.d.command, {"cmd": "send", "paths": [path]})
        from pilink.transfers import Offers
        again = Offers(os.path.join(self.h.tmp, "offers.json"))
        self.assertEqual(len(again.items), 1)
        with open(path, "a") as f:
            f.write("changed")
        oid = next(iter(again.items))
        self.assertIsNone(again.valid(oid))

    def test_receive_file_from_pc_is_sanitised(self):
        payload = b"data" * 1000
        reply, _, final = self.c.stream({"op": "file_push", "name": "../../etc/evil.txt", "size": len(payload)},
                                        send=payload)
        self.assertTrue(final["ok"])
        self.assertEqual(final["saved_as"], "evil.txt")
        with open(os.path.join(self.h.downloads, "evil.txt"), "rb") as f:
            self.assertEqual(f.read(), payload)
        reply, _, final = self.c.stream({"op": "file_push", "name": "evil.txt", "size": 3}, send=b"abc")
        self.assertEqual(final["saved_as"], "evil (1).txt")
        self.assertEqual(sorted(os.listdir(self.h.downloads)), ["evil (1).txt", "evil.txt"])

    def test_long_file_names_are_saved_with_their_extension(self):
        # Windows allows 255 characters, Linux 255 bytes: these were refused or lost their extension
        for name in ("a" * 240 + ".pdf", "\u4f1a" * 90 + ".docx", "\u062a\u0642\u0631\u064a\u0631 " * 25 + ".xlsx"):
            for _ in range(2):                                 # the second copy gets " (1)"
                _, _, final = self.c.stream({"op": "file_push", "name": name, "size": 3}, send=b"abc")
                self.assertTrue(final["ok"])
                self.assertEqual(os.path.splitext(final["saved_as"])[1], os.path.splitext(name)[1])
                with open(os.path.join(self.h.downloads, final["saved_as"]), "rb") as f:
                    self.assertEqual(f.read(), b"abc")
        self.assertEqual(len(os.listdir(self.h.downloads)), 6)

    def test_safe_name(self):
        for name, want in (("report.pdf", "report.pdf"), ("../.hidden.txt", "hidden.txt"), ("..", "file"),
                           ("a\ud800b.txt", "ab.txt"), ("x." + "y" * 300, "x." + "y" * 198)):
            self.assertEqual(safe_name(name), want)

    def test_short_upload_leaves_nothing(self):
        with self.assertRaises((StreamError, ConnectionError, OSError, Exception)):
            self.c.stream({"op": "file_push", "name": "x", "size": 10}, send=b"abc")   # size mismatch
        time.sleep(0.2)
        self.assertEqual(os.listdir(self.h.downloads), [])

    def test_unpaired_device_cannot_use_stream(self):
        stranger = self.h.client("stranger")
        stranger.pi, stranger.pi_addr = self.c.pi, self.c.pi_addr
        with self.assertRaises(Exception):
            stranger.stream({"op": "file_push", "name": "x", "size": 1}, send=b"x")
        self.assertEqual(os.listdir(self.h.downloads), [])

    def test_gestures(self):
        marker = os.path.join(self.h.tmp, "monitor-switched")
        with open(os.path.join(self.h.d.store.dir, "gestures.json"), "w") as f:
            json.dump({"monitor_toggle": {"run": ["touch", marker], "anytime": True},
                       "swipe3_up": {"run": ["touch", marker + "2"]}}, f)
        self.c.send_ctrl({"t": "gesture", "g": "monitor_toggle"})       # allowed without sharing
        self.c.send_ctrl({"t": "gesture", "g": "swipe3_up"})            # needs sharing: ignored
        self.c.send_ctrl({"t": "gesture", "g": "swipe3_right"})         # keys need sharing: ignored
        self.c.poll(0.5)
        self.assertTrue(os.path.exists(marker))
        self.assertFalse(os.path.exists(marker + "2"))
        self.assertEqual(self.h.rec.ev, [])
        self.share()
        self.c.send_ctrl({"t": "gesture", "g": "swipe3_right"})         # Alt+Tab
        self.c.send_ctrl({"t": "gesture", "g": "tap3"})
        self.c.send_ctrl({"t": "gesture", "g": "../../bin/sh"})         # bad name: ignored
        self.c.poll(0.4)
        keys = [e for e in self.h.rec.ev if e[0] == "key"]
        self.assertEqual(keys, [("key", 56, 1), ("key", 15, 1), ("key", 15, 0), ("key", 56, 0)])
        self.assertIn(("btn", 0x112, 1), self.h.rec.ev)
        self.assertIn(("btn", 0x112, 0), self.h.rec.ev)


if __name__ == "__main__":
    unittest.main()
