"""PiLink panel button (GTK 3): one widget any GTK panel can host.

    from pilink.panel import PanelButton
    button = PanelButton(some_gtk_box)        # packs itself into the box

Click = share / stop. Right-click = menu: Pair a PC, Send files to PC, Stop sharing,
Paired devices (with Remove). Follows the daemon live over its control socket (`watch`);
no polling while it is connected. A push button on a GPIO line can toggle sharing too
(PILINK_BUTTON_GPIO=17 by default on a Raspberry Pi 5, "off" to disable).

States (icon colour): off (no PC connected, grey), ready (a paired PC is connected),
asking (waiting for Allow on the PC, blinking), sharing, error (red, clears after 8 s).
"""
import json
import os
import socket
import subprocess
import sys
import threading

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk  # noqa: E402

ICON_DIR = os.path.expanduser("~/.local/share/icons/PiDarkIcons/scalable/devices")
ICON_PX = 48
TEXT = {"off": "PiLink: no PC connected", "ready": "PiLink: %s connected. Click to share its keyboard and mouse",
        "asking": "PiLink: waiting for Allow on %s…", "sharing": "PiLink: using %s's keyboard and mouse. Click to stop",
        "error": "PiLink: %s"}

CSS = b"""
#pilink-share { background: transparent; border: 1px solid transparent; border-radius: 11px;
                margin: 0 2px; padding: 0 9px; min-width: 46px; min-height: 42px; box-shadow: none; text-shadow: none; }
#pilink-share:hover { background: rgba(97, 212, 193, 0.12); }
#pilink-share.dim image { opacity: .45; }
menu.pi-menu, .pi-menu { background-color: #11171a; border: 1px solid #344548; padding: 6px; }
.pi-menu menuitem { padding: 8px 14px; border-radius: 8px; background: transparent; }
.pi-menu menuitem label { font-family: "PibotoLt", "Piboto", Sans; font-size: 14px; color: #dce5e7; }
.pi-menu menuitem:hover { background-color: #243b3c; }
.pi-menu menuitem:hover label { color: #61d4c1; }
.pi-menu menuitem:disabled label { color: #55666a; }
"""


def socket_path():
    base = os.environ.get("XDG_RUNTIME_DIR") or "/tmp/pilink-%d" % os.getuid()
    return os.path.join(base, "pilink.sock")


def request(obj, timeout=5):
    """One command to the daemon; returns its reply or {"ok": False, "error": ...}."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(socket_path())
            f = s.makefile("rwb")
            f.write((json.dumps(obj) + "\n").encode())
            f.flush()
            return json.loads(f.readline() or b"{}")
    except (OSError, ValueError) as e:
        return {"ok": False, "error": "PiLink is not running (%s)" % (getattr(e, "strerror", None) or e)}


class PanelButton:
    def __init__(self, parent_box, icon_px=ICON_PX):
        prov = Gtk.CssProvider()
        prov.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(parent_box.get_screen(), prov,
                                                 Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        self.icon_px = icon_px
        self.status = None           # last daemon status (None: not reachable)
        self.state = "off"
        self.error = ""
        self._icon_state = None
        self._timers = {}
        self.menu = None
        self.btn = Gtk.Button(name="pilink-share")
        self.image = Gtk.Image()
        self.btn.add(self.image)
        self.btn.connect("clicked", self.on_click)
        self.btn.connect("button-press-event", self.on_press)
        parent_box.pack_start(self.btn, False, False, 0)
        self.btn.show_all()
        self.render()
        threading.Thread(target=self._watch, daemon=True).start()
        self.attach_gpio_button()

    # -- daemon --------------------------------------------------------------------------
    def _watch(self):
        """Thread: follow the daemon's status events; reconnect when it restarts."""
        import time
        while True:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(socket_path())
                    s.sendall(b'{"cmd": "watch"}\n')
                    for line in s.makefile("rb"):
                        try:
                            ev = json.loads(line)
                        except ValueError:
                            continue
                        GLib.idle_add(self.on_event, ev)
            except OSError:
                pass
            GLib.idle_add(self.on_event, None)
            time.sleep(3)

    def on_event(self, ev):
        if ev is None:
            self.status = None
        elif ev.get("event") == "notice":
            self.set_error(str(ev.get("text", "")))
        elif ev.get("event") == "status" or "share" in ev:
            self.status = ev
        if self.state != "error":
            self.state = self.daemon_state()
        self.render()
        return False

    def daemon_state(self):
        st = self.status
        if not st:
            return "off"
        share = st.get("share")
        if share == "on":
            return "sharing"
        if share == "requesting":
            return "asking"
        return "ready" if any(p.get("connected") for p in st.get("peers", [])) else "off"

    def pc_name(self):
        st = self.status or {}
        if st.get("share_peer"):
            return st["share_peer"]
        names = [p["name"] for p in st.get("peers", []) if p.get("connected")]
        return names[0] if names else "the PC"

    def command(self, obj):
        """Runs a daemon command off the GTK thread; a failure shows in red."""
        def run():
            r = request(obj)
            if not r.get("ok"):
                err = str(r.get("error", "failed"))
                if err == "no PC connected":
                    err = ("%s is not connected. Start PiLink on the PC." % self.pc_name()
                           if (self.status or {}).get("peers") else
                           "No PC paired yet. Right-click > Pair a PC.")
                GLib.idle_add(self.set_error, err)
        threading.Thread(target=run, daemon=True).start()

    # -- state and drawing -----------------------------------------------------------------
    def set_error(self, text):
        self.error, self.state = text, "error"
        self._cancel("error")
        self._timers["error"] = GLib.timeout_add_seconds(8, self.clear_error)
        self.render()
        return False

    def clear_error(self):
        self._timers.pop("error", None)
        self.state = self.daemon_state()
        self.render()
        return False

    def _cancel(self, name):
        sid = self._timers.pop(name, None)
        if sid:
            GLib.source_remove(sid)

    def _blink(self):
        ctx = self.btn.get_style_context()
        (ctx.remove_class if ctx.has_class("dim") else ctx.add_class)("dim")
        return True

    def render(self):
        if self._icon_state != self.state:
            path = os.path.join(ICON_DIR, "panel-mouse-%s.svg" % self.state)
            if os.path.exists(path):
                self.image.set_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(path, self.icon_px, self.icon_px, True))
            else:
                self.image.set_from_icon_name("input-mouse-symbolic", Gtk.IconSize.LARGE_TOOLBAR)
                self.image.set_opacity(0.55 if self.state == "off" else 1.0)
            self._icon_state = self.state
        if self.state == "asking":
            if "blink" not in self._timers:
                self._timers["blink"] = GLib.timeout_add(500, self._blink)
        else:
            self._cancel("blink")
            self.btn.get_style_context().remove_class("dim")
        if self.status is None and self.state != "error":
            tip = "PiLink is not running (systemctl --user start pilink)"
        elif self.state == "error":
            tip = TEXT["error"] % self.error
        elif self.state == "off":
            tip = TEXT["off"] + ("" if (self.status or {}).get("peers") else ". Right-click > Pair a PC")
        else:
            tip = TEXT[self.state] % self.pc_name()
        self.btn.set_tooltip_text(tip)

    # -- input -----------------------------------------------------------------------------
    def on_click(self, _b):
        if self.state == "error":
            self._cancel("error")
            self.state = self.daemon_state()
            self.render()
            return
        if self.status is None:
            self.set_error("PiLink is not running (systemctl --user start pilink)")
            return
        self.command({"cmd": "stop" if self.state in ("asking", "sharing") else "share"})

    def on_press(self, _w, ev):
        if ev.button == 3:
            self.show_menu(ev)
            return True
        return False

    def show_menu(self, ev=None):
        menu = self.menu = Gtk.Menu()
        menu.get_style_context().add_class("pi-menu")
        menu.attach_to_widget(self.btn, None)
        up = self.status is not None
        busy = self.state in ("asking", "sharing")
        for label, cb, ok in (("Pair a PC…", self.pair_pc, up),
                              ("Send files to PC…", self.choose_files, up),
                              ("Stop sharing", lambda *_: self.command({"cmd": "stop"}), busy)):
            item = Gtk.MenuItem(label=label)
            item.set_sensitive(ok)
            item.connect("activate", cb)
            menu.append(item)
        peers = (self.status or {}).get("peers", [])
        devices = Gtk.MenuItem(label="Paired devices")
        devices.set_sensitive(bool(peers))
        if peers:
            sub = Gtk.Menu()
            sub.get_style_context().add_class("pi-menu")
            for p in peers:
                item = Gtk.MenuItem(label="%s  ·  %s  ·  %s" % (p["name"], p["fp"],
                                                               "connected" if p.get("connected") else "offline"))
                item.connect("activate", self.confirm_remove, p)
                sub.append(item)
            devices.set_submenu(sub)
        menu.append(devices)
        self.btn.set_has_tooltip(False)
        menu.connect("deactivate", lambda *_: GLib.timeout_add(300, self._menu_closed))
        menu.show_all()
        menu.popup_at_widget(self.btn, Gdk.Gravity.SOUTH, Gdk.Gravity.NORTH, ev)

    def _menu_closed(self):
        self.btn.set_has_tooltip(True)
        self.menu = None
        return False

    def pair_pc(self, *_):
        def run():
            r = request({"cmd": "pair"})
            if not r.get("ok"):
                GLib.idle_add(self.set_error, str(r.get("error", "failed")))
                return
            env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            try:      # the window waits for the PC, then shows the code and the fingerprint
                subprocess.Popen([sys.executable, "-m", "pilink.prompt"], env=env, start_new_session=True,
                                 stdin=subprocess.DEVNULL)
            except OSError as e:
                GLib.idle_add(self.set_error, "cannot open the pairing window: %s" % e)
        threading.Thread(target=run, daemon=True).start()

    def choose_files(self, *_):
        dlg = Gtk.FileChooserDialog(title="Send to %s" % self.pc_name(), action=Gtk.FileChooserAction.OPEN)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Send", Gtk.ResponseType.OK)
        dlg.set_select_multiple(True)
        dlg.set_keep_above(True)
        paths = dlg.get_filenames() if dlg.run() == Gtk.ResponseType.OK else []
        dlg.destroy()
        if paths:
            self.command({"cmd": "send", "paths": paths})

    def confirm_remove(self, _item, peer):
        dlg = Gtk.MessageDialog(message_type=Gtk.MessageType.QUESTION, buttons=Gtk.ButtonsType.OK_CANCEL,
                                text="Remove %s?" % peer["name"])
        dlg.format_secondary_text("It will no longer be able to connect. To use it again, pair it again.")
        dlg.set_keep_above(True)
        ok = dlg.run() == Gtk.ResponseType.OK
        dlg.destroy()
        if ok:
            self.command({"cmd": "remove", "id": peer["id"]})

    # -- optional hardware button ----------------------------------------------------------
    def attach_gpio_button(self):
        """A normally-open push button between a GPIO line and ground toggles sharing."""
        pin = os.environ.get("PILINK_BUTTON_GPIO") or os.environ.get("PI_REMOTE_BUTTON_GPIO") or "17"
        if pin.lower() == "off":
            return
        chip = None
        try:
            import gpiod
            chip = gpiod.Chip("pinctrl-rp1", gpiod.Chip.OPEN_BY_LABEL)
            line = chip.find_line("GPIO%d" % int(pin))
            if line is None:
                raise ValueError("line not found on the RP1 controller")
            line.request(consumer="pilink-toggle", type=gpiod.LINE_REQ_EV_BOTH_EDGES,
                         flags=gpiod.LINE_REQ_FLAG_BIAS_PULL_UP)
            pressed = line.get_value() == 0
        except (ImportError, OSError, ValueError, AttributeError) as exc:
            if chip is not None:
                chip.close()
            print("PiLink GPIO%s button unavailable: %s" % (pin, exc), file=sys.stderr)
            return
        timer = watch = 0

        def detach(*_):
            nonlocal timer, watch
            if timer:
                GLib.source_remove(timer)
                timer = 0
            if watch:
                GLib.source_remove(watch)
                watch = 0
                chip.close()

        def settled():
            nonlocal timer, pressed
            timer = 0
            try:
                down = line.get_value() == 0
            except OSError:
                detach()
                return False
            if down != pressed:
                pressed = down
                if down:
                    self.btn.clicked()
            return False

        def edge(_fd, condition):
            nonlocal timer
            if condition & (GLib.IO_ERR | GLib.IO_HUP | GLib.IO_NVAL):
                detach()
                return False
            try:
                line.event_read_multiple()
            except OSError:
                detach()
                return False
            if timer:
                GLib.source_remove(timer)
            timer = GLib.timeout_add(40, settled)       # debounce
            return True

        watch = GLib.io_add_watch(line.event_get_fd(), GLib.PRIORITY_DEFAULT,
                                  GLib.IO_IN | GLib.IO_ERR | GLib.IO_HUP | GLib.IO_NVAL, edge)
        self.btn.connect("destroy", detach)


def main():
    """Stand-alone test window: `python3 -m pilink.panel`."""
    win = Gtk.Window(title="PiLink")
    box = Gtk.Box()
    win.add(box)
    PanelButton(box)
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    Gtk.main()


if __name__ == "__main__":
    main()
