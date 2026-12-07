"""PiLink Settings window (GTK 3): `pilink settings`, or Settings… in the tray menu.

Pages: Paired PCs (what each PC may do, pair, remove), Push button (Raspberry Pi only),
General (tray icon at login, received-files folder) and Security (password lock).
Changes are written to ~/.config/pilink/settings.json and apply at once: the daemon and the
tray re-read the file, nothing restarts.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

from .panel import request, socket_path  # noqa: E402
from .settings import (PERM_LABELS, PERMS, Settings, is_raspberry_pi,  # noqa: E402
                       nearest_ground)
from .store import config_dir  # noqa: E402

APP_ID = "io.github.pilink.Settings"
TRAY_AUTOSTART = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"),
                              "autostart", "pilink-tray.desktop")


def ask_password(parent, title="PiLink settings are locked", text="Enter the PiLink settings password.",
                 check=None, tries=3):
    """Modal password prompt. Returns the password when check(pw) is true, else None."""
    settings = Settings()
    check = check or settings.check_password
    for attempt in range(tries):
        dlg = Gtk.Dialog(title=title, transient_for=parent, modal=True)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Unlock", Gtk.ResponseType.OK)
        dlg.set_default_response(Gtk.ResponseType.OK)
        dlg.set_keep_above(True)
        box = dlg.get_content_area()
        box.set_spacing(10)
        box.set_border_width(16)
        msg = Gtk.Label(label=text if attempt == 0 else "Wrong password. Try again.", xalign=0)
        entry = Gtk.Entry(visibility=False, activates_default=True, input_purpose=Gtk.InputPurpose.PASSWORD)
        box.add(msg)
        box.add(entry)
        dlg.show_all()
        ok = dlg.run() == Gtk.ResponseType.OK
        pw = entry.get_text()
        dlg.destroy()
        if not ok:
            return None
        if check(pw):
            return pw
        time.sleep(1.0 * (attempt + 1))          # slow down guessing
    return None


def new_password(parent, title="Set a settings password"):
    dlg = Gtk.Dialog(title=title, transient_for=parent, modal=True)
    dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Save", Gtk.ResponseType.OK)
    dlg.set_default_response(Gtk.ResponseType.OK)
    box = dlg.get_content_area()
    box.set_spacing(8)
    box.set_border_width(16)
    a = Gtk.Entry(visibility=False, placeholder_text="New password (at least 4 characters)")
    b = Gtk.Entry(visibility=False, placeholder_text="Repeat it", activates_default=True)
    err = Gtk.Label(xalign=0)
    for w in (a, b, err):
        box.add(w)
    dlg.show_all()
    while True:
        if dlg.run() != Gtk.ResponseType.OK:
            dlg.destroy()
            return None
        if len(a.get_text()) < 4:
            err.set_markup("<span foreground='#e06666'>Use at least 4 characters.</span>")
        elif a.get_text() != b.get_text():
            err.set_markup("<span foreground='#e06666'>The two entries differ.</span>")
        else:
            pw = a.get_text()
            dlg.destroy()
            return pw


def heading(text):
    lbl = Gtk.Label(xalign=0)
    lbl.set_markup("<b><big>%s</big></b>" % GLib.markup_escape_text(text))
    return lbl


def note(text):
    lbl = Gtk.Label(label=text, xalign=0, wrap=True, max_width_chars=70)
    lbl.get_style_context().add_class("dim-label")
    return lbl


class SettingsApp(Gtk.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID)
        self.win = None
        self.settings = Settings()
        self.password = None
        self.status = None
        self._peer_sig = None

    def do_activate(self):
        if self.win:
            self.win.present()
            return
        if self.settings.locked:
            self.password = ask_password(None)
            if self.password is None:
                return                       # not unlocked: no window, app exits
        self.build()
        threading.Thread(target=self._watch, daemon=True).start()

    # -- daemon ----------------------------------------------------------------------------
    def _watch(self):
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
                        if ev.get("event") == "status" or "share" in ev:
                            GLib.idle_add(self.on_status, ev)
            except OSError:
                pass
            GLib.idle_add(self.on_status, None)
            time.sleep(3)

    def on_status(self, st):
        self.status = st
        self.fill_peers()
        return False

    def command(self, obj, done=None):
        if self.password:
            obj = dict(obj, password=self.password)

        def run():
            r = request(obj)
            GLib.idle_add(self.after_command, r, done)
        threading.Thread(target=run, daemon=True).start()

    def after_command(self, r, done):
        if not r.get("ok"):
            self.error(str(r.get("error", "failed")) if not r.get("locked") else "Wrong settings password.")
        elif done:
            done(r)
        return False

    def save(self, setter, *args, **kw):
        """Runs a Settings setter; shows why if it cannot save. Returns True on success."""
        try:
            setter(*args, **kw)
            return True
        except (OSError, ValueError) as e:
            self.error("Cannot save: %s" % e)
            return False

    def error(self, text):
        dlg = Gtk.MessageDialog(transient_for=self.win, modal=True, message_type=Gtk.MessageType.ERROR,
                                buttons=Gtk.ButtonsType.CLOSE, text=text)
        dlg.run()
        dlg.destroy()

    # -- window ----------------------------------------------------------------------------
    def build(self):
        self.win = Gtk.ApplicationWindow(application=self, title="PiLink Settings")
        self.win.set_default_size(760, 560)
        self.win.set_icon_name("pilink")
        stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        side = Gtk.StackSidebar(stack=stack)
        side.set_size_request(170, -1)
        box = Gtk.Box()
        box.pack_start(side, False, False, 0)
        box.pack_start(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL), False, False, 0)
        box.pack_start(stack, True, True, 0)
        self.win.add(box)
        stack.add_titled(self.page_peers(), "peers", "Paired PCs")
        if is_raspberry_pi():
            stack.add_titled(self.page_button(), "button", "Push button")
        stack.add_titled(self.page_general(), "general", "General")
        stack.add_titled(self.page_security(), "security", "Security")
        self.win.show_all()

    def page(self, title, *intro):
        outer = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=24)
        box.add(heading(title))
        for t in intro:
            box.add(note(t))
        outer.add(box)
        return outer, box

    # Paired PCs
    def page_peers(self):
        outer, box = self.page("Paired PCs", "Choose what each PC may do on this computer. "
                               "Changes apply immediately.")
        pair = Gtk.Button(label="Pair a new PC…", halign=Gtk.Align.START)
        pair.connect("clicked", self.pair_pc)
        box.add(pair)
        self.peers_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add(self.peers_box)
        st = request({"cmd": "status"}, timeout=2)
        self.status = st if st.get("ok") else None
        self.fill_peers()
        return outer

    def fill_peers(self):
        st = self.status
        peers = (st or {}).get("peers", [])
        sig = None if st is None else [(p["id"], p.get("connected"), p["name"]) for p in peers]
        if sig == self._peer_sig:
            return
        self._peer_sig = sig
        for child in self.peers_box.get_children():
            child.destroy()
        if st is None:
            self.peers_box.add(note("PiLink is not running. Start it from the app menu or with "
                                    "'systemctl --user start pilink'."))
        elif not peers:
            self.peers_box.add(note("No PC paired yet. Click Pair a new PC, then on the PC choose "
                                    "Find devices > Pair."))
        for p in peers:
            frame = Gtk.Frame()
            grid = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin=12)
            title = Gtk.Label(xalign=0)
            title.set_markup("<b>%s</b>   %s" % (GLib.markup_escape_text(p["name"]),
                             "<span foreground='#4fb89f'>connected</span>" if p.get("connected")
                             else "<span foreground='#888888'>offline</span>"))
            grid.add(title)
            grid.add(note("Fingerprint %s · paired %s" % (
                p["fp"], time.strftime("%d %b %Y", time.localtime(p.get("paired_at") or 0)))))
            perms = self.settings.perms(p["id"])
            for perm in PERMS:
                cb = Gtk.CheckButton(label=PERM_LABELS[perm])
                cb.set_active(perms[perm])
                cb.connect("toggled", self.on_perm, p["id"], perm)
                grid.add(cb)
            rm = Gtk.Button(label="Remove this PC…", halign=Gtk.Align.START)
            rm.get_style_context().add_class("destructive-action")
            rm.connect("clicked", self.remove_pc, p)
            grid.add(rm)
            frame.add(grid)
            self.peers_box.add(frame)
        self.peers_box.show_all()

    def on_perm(self, cb, peer_id, perm):
        self.save(self.settings.set_perm, peer_id, perm, cb.get_active())

    def pair_pc(self, _b):
        def opened(_r):
            root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            env = dict(os.environ, PYTHONPATH=root + os.pathsep + os.environ.get("PYTHONPATH", ""))
            subprocess.Popen([sys.executable, "-m", "pilink.prompt"], env=env, start_new_session=True,
                             stdin=subprocess.DEVNULL)
        self.command({"cmd": "pair"}, opened)

    def remove_pc(self, _b, p):
        dlg = Gtk.MessageDialog(transient_for=self.win, modal=True, message_type=Gtk.MessageType.QUESTION,
                                buttons=Gtk.ButtonsType.OK_CANCEL, text="Remove %s?" % p["name"])
        dlg.format_secondary_text("It will no longer be able to connect. To use it again, pair it again.")
        ok = dlg.run() == Gtk.ResponseType.OK
        dlg.destroy()
        if ok:
            self.command({"cmd": "remove", "id": p["id"]})

    # Push button (Raspberry Pi)
    def page_button(self):
        outer, box = self.page(
            "Push button",
            "A push button on the Raspberry Pi header starts and stops sharing, like clicking the "
            "tray icon. Wire a normally-open button between the chosen GPIO pin and a ground (GND) "
            "pin. No power pin or resistor is needed: PiLink switches on the pin's internal pull-up.")
        enabled, gpio = self.settings.button()
        row = Gtk.Box(spacing=12)
        row.pack_start(Gtk.Label(label="Use a push button", xalign=0), False, False, 0)
        self.btn_switch = Gtk.Switch(active=enabled, halign=Gtk.Align.START)
        self.btn_switch.connect("notify::active", self.on_button_switch)
        row.pack_start(self.btn_switch, False, False, 0)
        box.add(row)
        row2 = Gtk.Box(spacing=12)
        row2.pack_start(Gtk.Label(label="GPIO pin", xalign=0), False, False, 0)
        self.pin_combo = Gtk.ComboBoxText()
        self.pin_combo.connect("changed", self.on_pin)
        row2.pack_start(self.pin_combo, False, False, 0)
        box.add(row2)
        self.wiring = note("")
        box.add(self.wiring)
        self.btn_state = Gtk.Label(xalign=0)
        box.add(self.btn_state)
        box.add(note("Only free pins are listed: pins used by I²C, serial, SPI or other programs are "
                     "hidden. The tray icon must be running for the button to work."))
        self.fill_pins(gpio)
        return outer

    def fill_pins(self, selected=None):
        from .gpio import pins
        self._filling = True
        if selected is None:
            selected = self.settings.button()[1]
        self.pin_combo.remove_all()
        self._pins = {}
        listed = pins()
        for g, header, state, _detail in listed:
            if state in ("free", "ours") or g == selected:
                self.pin_combo.append(str(g), "GPIO%d  (pin %d)%s" % (g, header, "  ·  in use by PiLink"
                                                                     if state == "ours" else ""))
                self._pins[g] = (header, state)
        if not self.pin_combo.set_active_id(str(selected)) and self._pins:
            self.pin_combo.set_active(0)
        self._filling = False
        self.show_button_state()

    def show_button_state(self):
        enabled, gpio = self.settings.button()
        self.pin_combo.set_sensitive(enabled)
        header, state = self._pins.get(gpio, (None, None))
        if header:
            self.wiring.set_text("Wiring: button between pin %d (GPIO%d) and pin %d (GND)."
                                 % (header, gpio, nearest_ground(header)))
        if not enabled:
            self.btn_state.set_markup("<span foreground='#888888'>Button off.</span>")
        elif state == "ours":
            self.btn_state.set_markup("<span foreground='#4fb89f'>Active on GPIO%d.</span>" % gpio)
        else:
            self.btn_state.set_markup("<span foreground='#d9a23b'>Not active yet: the tray icon picks it "
                                      "up in a moment (is the PiLink tray icon running?).</span>")

    def on_button_switch(self, sw, _p):
        self.save(self.settings.set_button, enabled=sw.get_active())
        GLib.timeout_add(1500, lambda: (self.fill_pins(), False)[1])

    def on_pin(self, combo):
        if getattr(self, "_filling", False) or combo.get_active_id() is None:
            return
        self.save(self.settings.set_button, gpio=int(combo.get_active_id()))
        GLib.timeout_add(1500, lambda: (self.fill_pins(), False)[1])

    # General
    def page_general(self):
        outer, box = self.page("General")
        row = Gtk.Box(spacing=12)
        row.pack_start(Gtk.Label(label="Show the PiLink icon in the system tray at login", xalign=0),
                       False, False, 0)
        sw = Gtk.Switch(active=self.tray_autostart(), halign=Gtk.Align.START)
        sw.connect("notify::active", lambda s, _p: self.set_tray_autostart(s.get_active()))
        row.pack_start(sw, False, False, 0)
        box.add(row)
        box.add(note("Turned off, open PiLink from the app menu when you need it."))
        box.add(Gtk.Separator())
        row2 = Gtk.Box(spacing=12)
        row2.pack_start(Gtk.Label(label="Save files received from a PC in", xalign=0), False, False, 0)
        chooser = Gtk.FileChooserButton(title="Received files folder", action=Gtk.FileChooserAction.SELECT_FOLDER)
        from .transfers import download_dir
        chooser.set_filename(self.settings.download_dir() or download_dir())
        chooser.connect("file-set", lambda c: self.save(self.settings.set_download_dir, c.get_filename()))
        row2.pack_start(chooser, False, False, 0)
        box.add(row2)
        box.add(Gtk.Separator())
        box.add(note("Keys and pairings are kept in %s. Gestures are mapped in gestures.json there." % config_dir()))
        return outer

    @staticmethod
    def tray_autostart():
        try:
            with open(TRAY_AUTOSTART) as f:
                return "Hidden=true" not in f.read()
        except OSError:
            return False

    def set_tray_autostart(self, on):
        try:
            with open(TRAY_AUTOSTART) as f:
                lines = [l for l in f.read().splitlines() if not l.startswith("Hidden=")]
        except OSError:
            self.error("The tray autostart entry is missing; reinstall PiLink to restore it.")
            return
        if not on:
            lines.append("Hidden=true")
        with open(TRAY_AUTOSTART, "w") as f:
            f.write("\n".join(lines) + "\n")

    # Security
    def page_security(self):
        outer, box = self.page(
            "Security",
            "A settings password protects this window, pairing a new PC, removing PCs and resetting "
            "PiLink (also from the command line). Sharing, sending files and the tray icon's other "
            "actions keep working without it.",
            "It stops people using this desktop from changing PiLink. It does not stop someone who can "
            "log in to this account from a terminal.")
        self.sec_state = Gtk.Label(xalign=0)
        box.add(self.sec_state)
        self.sec_buttons = Gtk.Box(spacing=8)
        box.add(self.sec_buttons)
        self.fill_security()
        return outer

    def fill_security(self):
        for c in self.sec_buttons.get_children():
            c.destroy()
        if self.settings.locked:
            self.sec_state.set_markup("Settings are <b>locked</b> with a password.")
            for label, cb in (("Change password…", self.set_password), ("Remove the lock…", self.remove_lock)):
                b = Gtk.Button(label=label)
                b.connect("clicked", cb)
                self.sec_buttons.add(b)
        else:
            self.sec_state.set_markup("Settings are <b>not locked</b>.")
            b = Gtk.Button(label="Lock with a password…")
            b.connect("clicked", self.set_password)
            self.sec_buttons.add(b)
        self.sec_buttons.show_all()

    def set_password(self, _b):
        pw = new_password(self.win)
        if pw and self.save(self.settings.set_password, pw):
            self.password = pw
            self.fill_security()

    def remove_lock(self, _b):
        if ask_password(self.win, "Remove the lock", "Enter the current password to remove the lock.") is None:
            return
        if not self.save(self.settings.set_password, None):
            return
        self.password = None
        self.fill_security()


def main():
    return SettingsApp().run([sys.argv[0]])


if __name__ == "__main__":
    sys.exit(main())
