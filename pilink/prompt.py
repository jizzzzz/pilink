"""Graphical pairing window (GTK 3). Started by the daemon when a PC asks to pair.

Talks to the daemon over the control socket; exits when pairing finishes or fails.
"""
import json
import socket
import sys

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

from .daemon import runtime_socket_path  # noqa: E402

CSS = b"""
#pilink { padding: 22px; }
#title { font-size: 15pt; font-weight: bold; }
#code { font-size: 40pt; font-weight: bold; letter-spacing: 18px; font-family: monospace; }
#fp { font-size: 20pt; font-weight: bold; font-family: monospace; }
#hint { opacity: 0.75; }
"""


class Prompt(Gtk.Window):
    def __init__(self, sock):
        super().__init__(title="PiLink pairing")
        self.sock = sock
        self.buf = b""
        self.set_keep_above(True)
        self.set_position(Gtk.WindowPosition.CENTER)
        self.set_default_size(460, -1)
        self.connect("destroy", Gtk.main_quit)
        prov = Gtk.CssProvider()
        prov.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(self.get_screen(), prov, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14, name="pilink")
        self.title = Gtk.Label(name="title", wrap=True)
        self.big = Gtk.Label()
        self.hint = Gtk.Label(name="hint", wrap=True, max_width_chars=48)
        buttons = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        self.cancel = Gtk.Button(label="Cancel")
        self.ok = Gtk.Button(label="Matches")
        self.ok.get_style_context().add_class("suggested-action")
        self.cancel.connect("clicked", lambda *_: self.send("pair_cancel"))
        self.ok.connect("clicked", self.on_ok)
        buttons.pack_start(self.cancel, False, False, 0)
        buttons.pack_start(self.ok, False, False, 0)
        for w in (self.title, self.big, self.hint, buttons):
            box.pack_start(w, False, False, 0)
        self.add(box)
        self.show_all()
        self.ok.hide()
        self.stage = None
        GLib.io_add_watch(sock.fileno(), GLib.IO_IN | GLib.IO_HUP | GLib.IO_ERR, self.on_data)
        self.send("watch", ui=True)

    def send(self, cmd, **kw):
        try:
            self.sock.sendall((json.dumps(dict(kw, cmd=cmd)) + "\n").encode())
        except OSError:
            Gtk.main_quit()

    def on_ok(self, *_):
        self.send("pair_confirm")
        self.ok.set_sensitive(False)
        self.hint.set_text("Waiting for the PC to confirm too…")

    def on_data(self, _fd, cond):
        if cond & (GLib.IO_HUP | GLib.IO_ERR):
            Gtk.main_quit()
            return False
        try:
            data = self.sock.recv(65536)
        except OSError:
            data = b""
        if not data:
            Gtk.main_quit()
            return False
        self.buf += data
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            try:
                self.handle(json.loads(line))
            except ValueError:
                pass
        return True

    def handle(self, ev):
        kind = ev.get("event")
        if kind == "status" and not ev.get("pairing") and self.stage is None:
            if not ev.get("pairing_open"):
                self.title.set_text("Pairing closed")
                self.hint.set_text("No PC asked to pair in time. Right-click the PiLink button > Pair a PC to try again.")
                GLib.timeout_add_seconds(3, Gtk.main_quit)
            elif ev.get("ok") is not None:        # first reply: nothing to show yet
                self.title.set_text("Waiting for a PC…")
                self.hint.set_text("On the PC: Find devices > Pair, next to %s." % ev.get("name", "this machine"))
            return
        if kind != "pair":
            return
        stage = ev.get("stage")
        if stage == self.stage and stage != "confirm":
            return
        self.stage = stage
        if stage == "code":
            self.title.set_text("%s wants to pair" % ev["name"])
            self.big.set_name("code")
            self.big.set_text(ev["code"])
            self.hint.set_text("Type this code on the PC. Not you? Press Cancel.")
        elif stage == "confirm":
            self.title.set_text("Verify the connection with %s" % ev["name"])
            self.big.set_name("fp")
            self.big.set_text(ev["fp"].replace("-", " · "))
            if ev.get("local_ok"):
                self.ok.set_sensitive(False)
                self.hint.set_text("Waiting for the PC to confirm too…")
            else:
                self.hint.set_text("Press Matches only if the PC shows exactly the same fingerprint.")
                self.ok.show()
        elif stage in ("done", "failed"):
            self.ok.hide()
            self.cancel.set_label("Close")
            self.cancel.connect("clicked", lambda *_: Gtk.main_quit())
            self.big.set_text("✓" if stage == "done" else "✕")
            self.big.set_name("code")
            self.title.set_text("Paired with %s" % ev["name"] if stage == "done" else "Pairing stopped")
            reasons = {"bad_code": "The code was wrong.", "timeout": "It took too long.",
                       "cancel": "It was cancelled.", "pc_cancel": "It was cancelled on the PC."}
            self.hint.set_text("" if stage == "done" else reasons.get(ev.get("reason"), ev.get("reason", "")))
            GLib.timeout_add_seconds(4, Gtk.main_quit)


def main():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(runtime_socket_path())
    except OSError:
        print("PiLink daemon is not running", file=sys.stderr)
        return 1
    Prompt(s)
    Gtk.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
