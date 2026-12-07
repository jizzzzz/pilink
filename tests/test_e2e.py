"""End to end: the real daemon on ::1 against the reference client. No uinput needed."""
import asyncio
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest

from pilink import daemon as dmod
from pilink.client import Client, PairError
from pilink.store import Store
from pilink.wire import InputState

from test_units import Rec


class FakeClip:
    available = True

    def __init__(self):
        self.set_calls, self.running = [], False

    def set(self, text):
        self.set_calls.append(text)

    def start(self):
        self.running = True

    def stop(self):
        self.running = False


class Harness:
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="pilink-test-")
        self.rec = Rec()
        self.clip = FakeClip()
        self.downloads = os.path.join(self.tmp, "downloads")
        os.makedirs(self.downloads)
        self.d = dmod.Daemon(Store(os.path.join(self.tmp, "pi")), port=0, host="::1", launch_ui=False,
                             sock_path=os.path.join(self.tmp, "ctl.sock"), sink_factory=lambda: self.rec,
                             offers_path=os.path.join(self.tmp, "offers.json"), download_dir=self.downloads,
                             clipboard=self.clip, flag_path=os.path.join(self.tmp, "pilink.sharing"))
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        asyncio.run_coroutine_threadsafe(self.d.start(), self.loop).result(5)
        self.addr = ("::1", self.d.port)
        self.clients = []

    def call(self, fn, *args):
        async def run():
            return fn(*args)
        return asyncio.run_coroutine_threadsafe(run(), self.loop).result(5)

    def client(self, name="pc"):
        c = Client(os.path.join(self.tmp, name), name="TEST-" + name)
        self.clients.append(c)
        return c

    def pair(self, c, pi_confirm=True, pc_confirm=True):
        def code():
            return self.call(lambda: self.d.pairing.code)

        def confirm(fp):
            self.pi_fp = self.call(lambda: self.d.pairing.fp)
            if pi_confirm:
                self.call(self.d.pair_local_confirm)
            return pc_confirm
        return c.pair(self.addr, code, confirm, wait_pi=5)

    def close(self):
        for c in self.clients:
            c.close()
        self.call(self.d.close)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        self.loop.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


class E2E(unittest.TestCase):
    def setUp(self):
        self.h = Harness()

    def tearDown(self):
        self.h.close()

    def paired_session(self):
        c = self.h.client()
        peer, _fp = self.h.pair(c)
        self.assertTrue(c.connect(peer, self.h.addr))
        return c, peer

    def test_discovery_and_pairing(self):
        c = self.h.client()
        found = c.discover([self.h.addr], timeout=0.5)
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0]["pairing"])
        self.assertEqual(found[0]["id"], self.h.d.store.id)
        peer, fp = self.h.pair(c)
        self.assertEqual(fp, self.h.pi_fp)
        self.assertEqual(self.h.d.store.peers[c.store.id].fp, fp)
        self.assertEqual(peer.id, self.h.d.store.id)
        # pairing is closed now: strangers get silence, the paired PC gets a blinded reply
        stranger = self.h.client("stranger")
        self.assertEqual(stranger.discover([self.h.addr], timeout=0.4), [])
        again = c.discover([self.h.addr], timeout=0.4)
        self.assertEqual(len(again), 1)
        self.assertIs(again[0]["peer"].id, again[0]["id"])
        self.assertFalse(again[0]["pairing"])
        # and its saved pairing survives a daemon restart (store reload)
        self.assertIn(c.store.id, Store(self.h.d.store.dir).peers)

    def test_pi_confirms_long_before_pc(self):
        """The Pi user presses Matches first; the PC user takes 7 s. Both must still save."""
        c = self.h.client()

        def confirm(fp):
            self.h.call(self.h.d.pair_local_confirm)
            c.poll(7)      # a real app keeps reading and ignores messages before its user decides
            return True
        peer, fp = c.pair(self.h.addr, lambda: self.h.call(lambda: self.h.d.pairing.code), confirm, wait_pi=5)
        time.sleep(0.2)
        self.assertIn(c.store.id, self.h.d.store.peers)
        self.assertEqual(peer.id, self.h.d.store.id)

    def test_pc_confirms_long_before_pi(self):
        c = self.h.client()
        threading.Timer(4.0, lambda: self.h.call(self.h.d.pair_local_confirm)).start()
        peer, fp = c.pair(self.h.addr, lambda: self.h.call(lambda: self.h.d.pairing.code),
                          lambda fp: True, wait_pi=10)
        self.assertIn(c.store.id, self.h.d.store.peers)

    def test_pc_can_start_sharing_and_pi_hello_has_boot(self):
        c, _ = self.paired_session()
        hello = c.wait_for("hello")
        self.assertIsNotNone(hello.get("boot"))
        c.send_ctrl({"t": "share_request"})
        c.poll(0.3)
        self.assertEqual(self.h.d.share, "on")
        self.assertEqual(self.h.d.share_peer, c.store.id)

    def test_reset_back_to_first_setup(self):
        c, _ = self.paired_session()
        old_id = self.h.d.store.id
        r = self.h.call(self.h.d.command, {"cmd": "reset"})
        self.assertEqual(r["removed"], ["TEST-pc"])
        self.assertEqual(self.h.d.store.peers, {})
        self.assertTrue(self.h.call(self.h.d.pairing_open))
        self.assertEqual(self.h.d.store.id, old_id)
        r = self.h.call(self.h.d.command, {"cmd": "reset", "identity": True})
        self.assertNotEqual(self.h.d.store.id, old_id)
        self.assertEqual(Store(self.h.d.store.dir).id, self.h.d.store.id)    # persisted
        # a fresh PC can pair from the beginning again
        c2 = self.h.client("again")
        found = c2.discover([self.h.addr], timeout=0.4)
        self.assertTrue(found and found[0]["pairing"])
        self.h.pair(c2)

    def test_wrong_code_three_times_locks(self):
        for i in range(3):
            c = self.h.client("bad%d" % i)
            with self.assertRaises(PairError) as e:
                c.pair(self.h.addr, lambda: "%04d" % ((int(self.h.d.pairing.code) + 1) % 10000))
            self.assertEqual(str(e.exception), "bad_code")
        c = self.h.client("after")
        with self.assertRaises(PairError) as e:
            c.pair(self.h.addr, lambda: "0000")
        self.assertEqual(str(e.exception), "locked")
        self.assertEqual(self.h.d.store.peers, {})

    def test_fingerprint_cancel_saves_nothing(self):
        c = self.h.client()
        with self.assertRaises(PairError):
            self.h.pair(c, pc_confirm=False)
        time.sleep(0.2)
        self.assertEqual(self.h.d.store.peers, {})
        self.assertEqual(c.store.peers, {})
        self.assertIsNone(self.h.d.pairing)

    def test_pi_cancel(self):
        c = self.h.client()

        def confirm(fp):
            self.h.call(self.h.d.pair_local_cancel)
            return True
        with self.assertRaises(PairError):
            c.pair(self.h.addr, lambda: self.h.call(lambda: self.h.d.pairing.code), confirm, wait_pi=3)
        self.assertEqual(self.h.d.store.peers, {})
        self.assertEqual(c.store.peers, {})

    def test_second_pc_gets_busy(self):
        a, b = self.h.client("a"), self.h.client("b")
        result = {}

        def first():
            try:
                a.pair(self.h.addr, lambda: (time.sleep(1.0), self.h.d.pairing.code)[1],
                       lambda fp: False)
            except PairError as e:
                result["a"] = str(e)
        t = threading.Thread(target=first)
        t.start()
        time.sleep(0.3)
        with self.assertRaises(PairError) as e:
            b.pair(self.h.addr, lambda: "0000")
        self.assertEqual(str(e.exception), "pair_busy")
        t.join(10)

    def test_session_hello_ping_and_strangers(self):
        c, peer = self.paired_session()
        self.assertIsNotNone(c.wait_for("hello"))
        self.assertEqual(c.wait_for("share_state")["on"], False)
        self.assertIn("w", c.wait_for("screen"))
        c.send_inner(b"\x02")
        c.poll(0.3)
        self.assertGreaterEqual(c.pongs, 2)
        # an unpaired device that knows the Pi's id gets no answer at all
        stranger = self.h.client("stranger")
        self.assertFalse(stranger.connect(peer, self.h.addr))

    def test_replay_ignored_and_roaming(self):
        c, _ = self.paired_session()
        c.poll(0.3)
        ping = c.session.seal(b"\x02")
        c._send(ping, c.pi_addr)
        c.poll(0.3)
        n = c.pongs
        c._send(ping, c.pi_addr)              # replay
        c.poll(0.3)
        self.assertEqual(c.pongs, n)
        # "new IP": a different source socket; the Pi follows the last authenticated packet
        c.sock.close()
        c.sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        c.sock.bind(("::1", 0))
        c.send_inner(b"\x02")
        c.poll(0.3)
        self.assertEqual(c.pongs, n + 1)

    def test_restarted_pc_app_is_heard(self):
        c, peer = self.paired_session()
        c.poll(0.3)
        # the PC app restarts: new boot id, control ids start at 1 again
        c.boot = "bmV3LWJvb3Q="
        c.ctrl_id = 0
        c.send_ctrl({"t": "hello", "name": "pc", "app": "x", "caps": ["input-v1"], "boot": c.boot})
        c.poll(0.3)
        self.assertEqual(self.h.d.peer_info[c.store.id]["boot"], c.boot)

    def test_share_flow_and_input(self):
        dmod.INPUT_SILENCE = 0.3
        try:
            c, _ = self.paired_session()
            c.poll(0.2)
            self.assertTrue(self.h.call(self.h.d.request_share)["ok"])
            self.assertIsNotNone(c.wait_for("share_request"))
            c.send_ctrl({"t": "share_accept"})
            c.poll(0.2)
            self.assertEqual(self.h.d.share, "on")
            self.assertTrue(c.wait_for("share_state")["on"] in (True, False))
            rec = self.h.rec
            c.send_input(InputState(True, 100, 200))            # first packet primes the sequence
            # packet with A down is "lost"; the next one repeats it
            c.send_input(InputState(True, 100, 200, events=[(1, 30, 1), (2, 30, 0)]))
            c.send_input(InputState(True, 100, 200, buttons=1, wheel_v=0, down=[42]))
            c.send_input(InputState(True, 100, 200, buttons=0, wheel_v=240, down=[42]))
            c.poll(0.3)
            keys = [e for e in rec.ev if e[0] == "key"]
            self.assertEqual(keys[:3], [("key", 30, 1), ("key", 30, 0), ("key", 42, 1)])
            self.assertIn(("btn", 0x110, 1), rec.ev)
            self.assertIn(("btn", 0x110, 0), rec.ev)
            self.assertIn(("wheel", 240, 0), rec.ev)
            self.assertIn(("move", 100, 200), rec.ev)
            # PC goes quiet with shift held: released within INPUT_SILENCE + tick
            time.sleep(1.6)
            self.assertIn(("key", 42, 0), rec.ev)
            self.h.call(self.h.d.stop_share)
            self.assertIsNotNone(c.wait_for("share_stop"))
            self.assertIn(("close",), rec.ev)
        finally:
            dmod.INPUT_SILENCE = 3

    def test_input_ignored_when_not_sharing_and_remove(self):
        c, _ = self.paired_session()
        c.send_input(InputState(True, 1, 1, events=[(1, 30, 1)], down=[30]))
        c.poll(0.2)
        self.assertEqual(self.h.rec.ev, [])
        self.assertTrue(self.h.call(self.h.d.command, {"cmd": "remove", "id": c.store.id.hex()[:6]})["ok"])
        c.send_inner(b"\x02")
        n = c.pongs
        c.poll(0.3)
        self.assertEqual(c.pongs, n)          # session gone
        self.assertFalse(c.connect(self.h.d.store and list(c.store.peers.values())[0], self.h.addr))
        self.assertTrue(self.h.call(self.h.d.pairing_open))   # no peers left: open again


if __name__ == "__main__":
    unittest.main()
