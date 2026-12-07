"""PiLink tray icon: a StatusNotifierItem, the standard Linux system-tray protocol.

Shown by Raspberry Pi OS (wf-panel-pi tray), KDE Plasma, LXQt, Xfce (status tray plugin),
Cinnamon, MATE, Budgie, waybar, and GNOME with the AppIndicator extension. Uses only
PyGObject (GLib/Gio for D-Bus, GTK 3 for the file and confirm dialogs): no extra libraries.

    pilink tray           start the tray icon (login autostart); does nothing if already running
    pilink tray --open    from the app menu: start PiLink if needed, open pairing when no PC is
                          paired yet, otherwise say how it is connected

Left click = share / stop. Right click = menu (Settings… opens the Settings window). Follows the daemon over its control socket
(`watch`), no polling. A GPIO push button can toggle sharing too (see panel.attach_gpio).
"""
import os
import shutil
import subprocess
import sys
import threading
import time

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf, Gio, GLib, Gtk  # noqa: E402

from .desktop import notify  # noqa: E402
from .panel import request, socket_path  # noqa: E402
from .settings import Settings, is_raspberry_pi, settings_path  # noqa: E402

APP_ID = "io.github.pilink.Tray"
ICON_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icons")
ITEM_PATH = "/StatusNotifierItem"
MENU_PATH = "/MenuBar"
WATCHER = "org.kde.StatusNotifierWatcher"
PIXMAP_SIZES = (22, 32, 48)

SNI_XML = """<node><interface name="org.kde.StatusNotifierItem">
 <property name="Category" type="s" access="read"/><property name="Id" type="s" access="read"/>
 <property name="Title" type="s" access="read"/><property name="Status" type="s" access="read"/>
 <property name="WindowId" type="i" access="read"/><property name="IconName" type="s" access="read"/>
 <property name="IconThemePath" type="s" access="read"/><property name="IconPixmap" type="a(iiay)" access="read"/>
 <property name="OverlayIconName" type="s" access="read"/><property name="OverlayIconPixmap" type="a(iiay)" access="read"/>
 <property name="AttentionIconName" type="s" access="read"/><property name="AttentionIconPixmap" type="a(iiay)" access="read"/>
 <property name="AttentionMovieName" type="s" access="read"/><property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
 <property name="ItemIsMenu" type="b" access="read"/><property name="Menu" type="o" access="read"/>
 <method name="ContextMenu"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
 <method name="Activate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
 <method name="SecondaryActivate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
 <method name="Scroll"><arg name="delta" type="i" direction="in"/><arg name="orientation" type="s" direction="in"/></method>
 <signal name="NewTitle"/><signal name="NewIcon"/><signal name="NewAttentionIcon"/><signal name="NewOverlayIcon"/>
 <signal name="NewToolTip"/><signal name="NewStatus"><arg name="status" type="s"/></signal>
</interface></node>"""

MENU_XML = """<node><interface name="com.canonical.dbusmenu">
 <property name="Version" type="u" access="read"/><property name="TextDirection" type="s" access="read"/>
 <property name="Status" type="s" access="read"/><property name="IconThemePath" type="as" access="read"/>
 <method name="GetLayout"><arg type="i" name="parentId" direction="in"/><arg type="i" name="recursionDepth" direction="in"/>
  <arg type="as" name="propertyNames" direction="in"/><arg type="u" name="revision" direction="out"/>
  <arg type="(ia{sv}av)" name="layout" direction="out"/></method>
 <method name="GetGroupProperties"><arg type="ai" name="ids" direction="in"/><arg type="as" name="propertyNames" direction="in"/>
  <arg type="a(ia{sv})" name="properties" direction="out"/></method>
 <method name="GetProperty"><arg type="i" name="id" direction="in"/><arg type="s" name="name" direction="in"/>
  <arg type="v" name="value" direction="out"/></method>
 <method name="Event"><arg type="i" name="id" direction="in"/><arg type="s" name="eventId" direction="in"/>
  <arg type="v" name="data" direction="in"/><arg type="u" name="timestamp" direction="in"/></method>
 <method name="EventGroup"><arg type="a(isvu)" name="events" direction="in"/><arg type="ai" name="idErrors" direction="out"/></method>
 <method name="AboutToShow"><arg type="i" name="id" direction="in"/><arg type="b" name="needUpdate" direction="out"/></method>
 <method name="AboutToShowGroup"><arg type="ai" name="ids" direction="in"/><arg type="ai" name="updatesNeeded" direction="out"/>
  <arg type="ai" name="idErrors" direction="out"/></method>
 <signal name="ItemsPropertiesUpdated"><arg type="a(ia{sv})" name="updatedProps"/><arg type="a(ias)" name="removedProps"/></signal>
 <signal name="LayoutUpdated"><arg type="u" name="revision"/><arg type="i" name="parent"/></signal>
 <signal name="ItemActivationRequested"><arg type="i" name="id"/><arg type="u" name="timestamp"/></signal>
</interface></node>"""

TIP = {"down": "PiLink is not running", "off": "No PC connected", "ready": "%s connected: click to share",
       "asking": "Waiting for Allow on %s…", "sharing": "Using %s's keyboard and mouse: click to stop"}


def pixmaps(state):
    """IconPixmap data (ARGB32, network byte order) for hosts that ignore icon names."""
    out = []
    path = os.path.join(ICON_DIR, "pilink-%s.svg" % state)
    for size in PIXMAP_SIZES:
        try:
            pb = GdkPixbuf.Pixbuf.new_from_file_at_scale(path, size, size, True)
        except GLib.Error:
            return []
        if not pb.get_has_alpha():
            pb = pb.add_alpha(False, 0, 0, 0)
        w, h, rs, px = pb.get_width(), pb.get_height(), pb.get_rowstride(), pb.get_pixels()
        argb = bytearray(w * h * 4)
        o = 0
        for y in range(h):
            row = y * rs
            for x in range(w):
                i = row + x * 4
                argb[o:o + 4] = bytes((px[i + 3], px[i], px[i + 1], px[i + 2]))
                o += 4
        out.append((w, h, bytes(argb)))
    return out


class Tray(Gtk.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
        self.conn = None
        self.started = False
        self.status = None        # last daemon status; None = daemon not reachable
        self.state = "down"
        self.revision = 1
        self.menu_sig = None
        self.items = {}
        self._pix = {}
        self.bus_name = "org.kde.StatusNotifierItem-%d-1" % os.getpid()
        self.settings = Settings()
        self.button = None            # (enabled, gpio) attached now
        self.button_detach = None
        self.button_retry = 0
        self.button_want = None

    # -- start-up and single instance ------------------------------------------------------
    def do_command_line(self, cmdline):
        args = cmdline.get_arguments()[1:]
        if not self.started:
            self.started = True
            self.hold()                      # no windows: stay running
            self.setup()
        if "--open" in args:
            GLib.idle_add(self.open_from_menu)
        return 0

    def setup(self):
        self.conn = self.get_dbus_connection() or Gio.bus_get_sync(Gio.BusType.SESSION, None)
        sni = Gio.DBusNodeInfo.new_for_xml(SNI_XML).interfaces[0]
        menu = Gio.DBusNodeInfo.new_for_xml(MENU_XML).interfaces[0]
        self.conn.register_object(ITEM_PATH, sni, self.on_item_call, self.on_item_prop, None)
        self.conn.register_object(MENU_PATH, menu, self.on_menu_call, self.on_menu_prop, None)
        Gio.bus_own_name_on_connection(self.conn, self.bus_name, Gio.BusNameOwnerFlags.NONE,
                                       self.on_name, None)
        self.rebuild_menu()
        threading.Thread(target=self._watch, daemon=True).start()
        if is_raspberry_pi():
            self.apply_button()
            # follow Settings changes (inotify, no polling)
            os.makedirs(os.path.dirname(settings_path()), exist_ok=True)
            self.mon = Gio.File.new_for_path(os.path.dirname(settings_path())).monitor_directory(
                Gio.FileMonitorFlags.NONE, None)
            self.mon.connect("changed", self.on_config_changed)

    # -- push button (Raspberry Pi) --------------------------------------------------------
    def on_config_changed(self, _mon, f, _other, event):
        if f.get_basename() == "settings.json" and event in (
                Gio.FileMonitorEvent.CHANGES_DONE_HINT, Gio.FileMonitorEvent.CREATED,
                Gio.FileMonitorEvent.MOVED_IN, Gio.FileMonitorEvent.RENAMED, Gio.FileMonitorEvent.DELETED):
            GLib.timeout_add(200, self.apply_button)

    def apply_button(self):
        self.settings.reload(force=True)
        env = (os.environ.get("PILINK_BUTTON_GPIO") or "").strip()
        if env.lower() == "off":
            want = (False, 0)
        elif env.isdigit():
            want = (True, int(env))
        else:
            want = self.settings.button()            # unset or not a number: use Settings
        if want == self.button and (self.button_detach or not want[0]):
            return False
        if want != self.button_want:
            self.button_want = want
            self.button_retry = 0                    # a new pin gets its own retries
        if self.button_detach:
            self.button_detach()
            self.button_detach = None
        self.button = want
        if want[0]:
            from .gpio import attach
            self.button_detach, err = attach(want[1], self.toggle, self.on_button_lost)
            if err and self.button_retry < 5:          # e.g. still held by an old process
                self.button_retry += 1
                self.button = None
                GLib.timeout_add_seconds(3, self.apply_button)
            elif not err:
                self.button_retry = 0
        return False

    def on_button_lost(self):
        """The GPIO line failed (gpio released it): attach it again in a few seconds."""
        self.button_detach = None
        self.button = None
        self.button_retry = 0
        GLib.timeout_add_seconds(3, self.apply_button)

    def on_name(self, conn, _name):
        # (re)register whenever a tray host's watcher appears, e.g. after the panel restarts
        Gio.bus_watch_name_on_connection(conn, WATCHER, Gio.BusNameWatcherFlags.NONE,
                                         self.register, None)

    def register(self, conn, _name, _owner):
        conn.call(WATCHER, "/StatusNotifierWatcher", WATCHER, "RegisterStatusNotifierItem",
                  GLib.Variant("(s)", (self.bus_name,)), None, Gio.DBusCallFlags.NONE, -1, None, None)

    # -- daemon ----------------------------------------------------------------------------
    def _watch(self):
        import json
        import socket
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
            notify("PiLink", str(ev.get("text", "")))
        elif ev.get("event") == "status" or "share" in ev:
            self.status = ev
        self.update()
        return False

    def daemon_state(self):
        st = self.status
        if st is None:
            return "down"
        if st.get("share") == "on":
            return "sharing"
        if st.get("share") == "requesting":
            return "asking"
        return "ready" if any(p.get("connected") for p in st.get("peers", [])) else "off"

    def pc_name(self):
        st = self.status or {}
        if st.get("share_peer"):
            return st["share_peer"]
        names = [p["name"] for p in st.get("peers", []) if p.get("connected")]
        return names[0] if names else "the PC"

    def tooltip(self):
        if self.state in ("ready", "asking", "sharing"):
            return TIP[self.state] % self.pc_name()
        if self.state == "off" and not (self.status or {}).get("peers"):
            return "No PC paired yet: right-click > Pair a PC"
        return TIP[self.state]

    def command(self, obj, done=None):
        def run():
            r = request(obj)
            if not r.get("ok"):
                err = str(r.get("error", "failed"))
                if err == "no PC connected":
                    err = ("%s is not connected. Start PiLink on the PC." % self.pc_name()
                           if (self.status or {}).get("peers") else "No PC paired yet: right-click > Pair a PC")
                GLib.idle_add(notify, "PiLink", err)
            elif done:
                GLib.idle_add(done, r)
        threading.Thread(target=run, daemon=True).start()

    # -- actions ---------------------------------------------------------------------------
    def toggle(self):
        if self.status is None:
            self.start_daemon()
        elif self.state in ("asking", "sharing"):
            self.command({"cmd": "stop"})
        else:
            self.command({"cmd": "share"})

    def start_daemon(self):
        if shutil.which("systemctl") and subprocess.run(
                ["systemctl", "--user", "cat", "pilink.service"], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL).returncode == 0:
            subprocess.Popen(["systemctl", "--user", "start", "pilink.service"], start_new_session=True)
        else:
            subprocess.Popen([sys.executable, "-m", "pilink", "daemon"], env=self.child_env(),
                             start_new_session=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def child_env(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return dict(os.environ, PYTHONPATH=root + os.pathsep + os.environ.get("PYTHONPATH", ""))

    def open_from_menu(self):
        """App-menu launch: make sure it runs, then pair or report."""
        if request({"cmd": "status"}, timeout=2).get("ok"):
            self._report()
            return False
        self.start_daemon()
        notify("PiLink", "Starting PiLink…")

        def wait(tries=[20]):
            tries[0] -= 1
            if request({"cmd": "status"}, timeout=1).get("ok"):
                self._report()
                return False
            if tries[0] <= 0:
                notify("PiLink", "PiLink did not start. Check: journalctl --user-unit pilink")
                return False
            return True
        GLib.timeout_add(500, wait)
        return False

    def _report(self):
        st = request({"cmd": "status"}, timeout=2)
        if not st.get("peers"):
            self.pair_pc()
        else:
            self.open_settings()

    def pair_pc(self, *_):
        obj = {"cmd": "pair"}
        if self.settings.locked:
            from .settings_window import ask_password
            pw = ask_password(None, text="Enter the PiLink settings password to pair a new PC.")
            if pw is None:
                return
            obj["password"] = pw

        def run():
            r = request(obj)
            if not r.get("ok"):
                GLib.idle_add(notify, "PiLink", str(r.get("error", "cannot open pairing")))
                return
            try:
                subprocess.Popen([sys.executable, "-m", "pilink.prompt"], env=self.child_env(),
                                 start_new_session=True, stdin=subprocess.DEVNULL)
            except OSError as e:
                GLib.idle_add(notify, "PiLink", "cannot open the pairing window: %s" % e)
        threading.Thread(target=run, daemon=True).start()

    def open_settings(self, *_):
        subprocess.Popen([sys.executable, "-m", "pilink", "settings"], env=self.child_env(),
                         start_new_session=True, stdin=subprocess.DEVNULL)

    def choose_files(self):
        dlg = Gtk.FileChooserDialog(title="Send to %s" % self.pc_name(), action=Gtk.FileChooserAction.OPEN)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Send", Gtk.ResponseType.OK)
        dlg.set_select_multiple(True)
        dlg.set_keep_above(True)
        paths = dlg.get_filenames() if dlg.run() == Gtk.ResponseType.OK else []
        dlg.destroy()
        if paths:
            self.command({"cmd": "send", "paths": paths},
                         lambda r: notify("PiLink", "Offered %d file(s) to %s." % (len(paths), self.pc_name())))

    def open_downloads(self):
        from .transfers import download_dir
        path = self.settings.download_dir() or download_dir()     # the folder chosen in Settings
        os.makedirs(path, exist_ok=True)
        try:
            Gio.AppInfo.launch_default_for_uri(GLib.filename_to_uri(path, None), None)
        except GLib.Error as e:
            notify("PiLink", "cannot open %s: %s" % (path, e.message))

    # -- icon ------------------------------------------------------------------------------
    def icon_state(self):
        return "off" if self.state == "down" else self.state

    def update(self):
        old = self.state
        self.state = self.daemon_state()
        if self.conn:
            if old != self.state:
                self.emit_item("NewIcon")
                self.emit_item("NewStatus", GLib.Variant("(s)", (self.sni_status(),)))
            self.emit_item("NewToolTip")
            self.rebuild_menu()

    def sni_status(self):
        return "NeedsAttention" if self.state == "asking" else "Active"

    def emit_item(self, name, params=None):
        try:
            self.conn.emit_signal(None, ITEM_PATH, "org.kde.StatusNotifierItem", name, params)
        except GLib.Error:
            pass

    def on_item_prop(self, _conn, _sender, _path, _iface, name):
        icon = "pilink-" + self.icon_state()
        if name in ("IconPixmap", "AttentionIconPixmap"):
            st = self.icon_state() if name == "IconPixmap" else "asking"
            if st not in self._pix:
                self._pix[st] = pixmaps(st)
            return GLib.Variant("a(iiay)", self._pix[st])
        values = {
            "Category": ("s", "Hardware"), "Id": ("s", "pilink"), "Title": ("s", "PiLink"),
            "Status": ("s", self.sni_status()), "WindowId": ("i", 0), "IconName": ("s", icon),
            "IconThemePath": ("s", ICON_DIR), "OverlayIconName": ("s", ""),
            "OverlayIconPixmap": ("a(iiay)", []), "AttentionIconName": ("s", "pilink-asking"),
            "AttentionMovieName": ("s", ""), "ItemIsMenu": ("b", False), "Menu": ("o", MENU_PATH),
            "ToolTip": ("(sa(iiay)ss)", (icon, [], "PiLink", self.tooltip())),
        }
        if name in values:
            return GLib.Variant(*values[name])
        return None

    def on_item_call(self, _conn, _sender, _path, _iface, method, _params, invocation):
        if method == "Activate":
            GLib.idle_add(self.toggle)
        elif method in ("SecondaryActivate", "ContextMenu"):
            pass            # hosts show the exported menu themselves
        invocation.return_value(None)

    # -- menu (com.canonical.dbusmenu) -----------------------------------------------------
    def rebuild_menu(self):
        up = self.status is not None
        busy = self.state in ("asking", "sharing")
        peers = (self.status or {}).get("peers", [])
        head = {"down": "PiLink is not running", "off": "PiLink: no PC connected",
                "ready": "PiLink: %s connected" % self.pc_name(),
                "asking": "PiLink: waiting for %s" % self.pc_name(),
                "sharing": "PiLink: sharing with %s" % self.pc_name()}[self.state]
        items = [
            {"id": 1, "label": head, "enabled": False},
            {"id": 2, "label": "Start PiLink", "visible": not up},
            {"id": 3, "label": "Stop sharing" if busy else "Share keyboard and mouse",
             "enabled": busy or self.state == "ready", "visible": up},
            {"id": 4, "type": "separator"},
            {"id": 5, "label": "Pair a PC…", "enabled": up},
            {"id": 6, "label": "Send files to PC…", "enabled": up and self.state != "off"},
            {"id": 7, "label": "Open received files"},
            {"id": 8, "label": "Paired devices", "enabled": bool(peers),
             "children": [{"id": 100 + i, "label": "%s  ·  %s  ·  %s" % (
                 p["name"], p["fp"], "connected" if p.get("connected") else "offline"), "peer": p}
                 for i, p in enumerate(peers)]},
            {"id": 9, "type": "separator"},
            {"id": 10, "label": "Settings…"},
        ]
        sig = repr([(i["id"], i.get("label"), i.get("enabled"), i.get("visible"),
                     [c["label"] for c in i.get("children", [])]) for i in items])
        self.root = {"id": 0, "children": items}
        self.items = {0: self.root}
        for it in items:
            self.items[it["id"]] = it
            for c in it.get("children", []):
                self.items[c["id"]] = c
        if sig != self.menu_sig:
            self.menu_sig = sig
            self.revision += 1
            if self.conn:
                try:
                    self.conn.emit_signal(None, MENU_PATH, "com.canonical.dbusmenu", "LayoutUpdated",
                                          GLib.Variant("(ui)", (self.revision, 0)))
                except GLib.Error:
                    pass

    @staticmethod
    def props(item):
        p = {}
        if item["id"] == 0 or item.get("children"):
            p["children-display"] = GLib.Variant("s", "submenu")
        if item.get("type") == "separator":
            p["type"] = GLib.Variant("s", "separator")
        if "label" in item:
            p["label"] = GLib.Variant("s", item["label"].replace("_", "__"))
        p["enabled"] = GLib.Variant("b", item.get("enabled", True))
        p["visible"] = GLib.Variant("b", item.get("visible", True))
        return p

    def node(self, item, depth):
        kids = []
        if depth != 0:
            kids = [GLib.Variant("(ia{sv}av)", self.node(c, depth - 1)) for c in item.get("children", [])]
        return (item["id"], self.props(item), kids)

    def on_menu_prop(self, _conn, _sender, _path, _iface, name):
        return {"Version": GLib.Variant("u", 3), "TextDirection": GLib.Variant("s", "ltr"),
                "Status": GLib.Variant("s", "normal"),
                "IconThemePath": GLib.Variant("as", [ICON_DIR])}.get(name)

    def on_menu_call(self, _conn, _sender, _path, _iface, method, params, invocation):
        args = params.unpack()
        if method == "GetLayout":
            item = self.items.get(args[0], self.root)
            invocation.return_value(GLib.Variant("(u(ia{sv}av))", (self.revision, self.node(item, args[1]))))
        elif method == "GetGroupProperties":
            out = [(i, self.props(self.items[i])) for i in args[0] if i in self.items]
            invocation.return_value(GLib.Variant("(a(ia{sv}))", (out,)))
        elif method == "GetProperty":
            item = self.items.get(args[0])
            value = self.props(item).get(args[1]) if item else None
            if value is None:
                invocation.return_dbus_error("com.canonical.dbusmenu.Error", "no such property")
            else:
                invocation.return_value(GLib.Variant("(v)", (value,)))
        elif method == "Event":
            if args[1] == "clicked":
                GLib.idle_add(self.on_menu_click, args[0])
            invocation.return_value(None)
        elif method == "EventGroup":
            for ev in args[0]:
                if ev[1] == "clicked":
                    GLib.idle_add(self.on_menu_click, ev[0])
            invocation.return_value(GLib.Variant("(ai)", ([],)))
        elif method == "AboutToShow":
            invocation.return_value(GLib.Variant("(b)", (False,)))
        elif method == "AboutToShowGroup":
            invocation.return_value(GLib.Variant("(aiai)", ([], [])))
        else:
            invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", method)

    def on_menu_click(self, item_id):
        item = self.items.get(item_id) or {}
        if item_id == 2:
            self.open_from_menu()
        elif item_id == 3:
            self.toggle()
        elif item_id == 5:
            self.pair_pc()
        elif item_id == 6:
            self.choose_files()
        elif item_id == 7:
            self.open_downloads()
        elif item_id == 10 or "peer" in item:
            self.open_settings()
        return False


def main(argv=None):
    app = Tray()
    return app.run([sys.argv[0]] + list(argv if argv is not None else sys.argv[1:]))


if __name__ == "__main__":
    sys.exit(main())
