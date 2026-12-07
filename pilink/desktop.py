"""Small desktop integrations: clipboard (Wayland wl-clipboard, X11 xclip set-only) and
notifications (org.freedesktop.Notifications via gdbus). All optional: missing tools just
disable the feature, the receiver keeps working."""
import asyncio
import base64
import logging
import os
import shutil
import subprocess
import threading

log = logging.getLogger("pilink.desktop")
CLIP_MAX = 1024 * 1024        # bytes of UTF-8 text synced; bigger copies stay local


def _reap(p):
    """Waits for a helper process in the background so it never lingers as a zombie."""
    threading.Thread(target=p.wait, daemon=True).start()


def _gv_str(text):
    """A string as GVariant text: gdbus parses every argument that way (and would read a file
    name such as "-x.txt" as an option, or "[1]" as an array)."""
    return "'" + str(text).replace("\\", "\\\\").replace("'", "\\'") + "'"


def notify(summary, body=""):
    if not shutil.which("gdbus"):
        log.info("%s %s", summary, body)
        return
    try:
        _reap(subprocess.Popen(["gdbus", "call", "--session", "--dest", "org.freedesktop.Notifications",
                                "--object-path", "/org/freedesktop/Notifications",
                                "--method", "org.freedesktop.Notifications.Notify",
                                "'PiLink'", "0", "'input-mouse'", _gv_str(summary), _gv_str(body),
                                "@as []", "@a{sv} {}", "5000"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True))
    except OSError:
        pass


def ensure_wayland_env():
    """Sets WAYLAND_DISPLAY from the compositor's socket when the service environment lacks it
    (pilink.service starts before labwc exports it). Returns the display name or None."""
    name = os.environ.get("WAYLAND_DISPLAY")
    if name:
        return name
    run = os.environ.get("XDG_RUNTIME_DIR") or "/run/user/%d" % os.getuid()
    try:
        socks = sorted(n for n in os.listdir(run)
                       if n.startswith("wayland-") and not n.endswith(".lock"))
    except OSError:
        socks = []
    if not socks:
        return None
    os.environ["WAYLAND_DISPLAY"] = socks[0]
    log.info("using Wayland display %s", socks[0])
    return socks[0]


class Clipboard:
    """Follows the local clipboard while running and sets it on request.

    on_change(text) is called for local copies only: text we set from the PC is not echoed back.
    """

    def __init__(self, on_change):
        self.on_change = on_change
        self.proc = None
        self.task = None
        self.last = None              # last text known on both sides
        self.wayland = self.x11 = False
        self._detect()

    def _detect(self):
        """The service usually starts before the compositor (and before the session exports
        WAYLAND_DISPLAY to systemd), so look again on use and fall back to the socket itself.
        X11 is only a fallback: keep looking for Wayland while only X11 is found."""
        if self.wayland:
            return
        ensure_wayland_env()
        self.wayland = bool(os.environ.get("WAYLAND_DISPLAY")) and bool(shutil.which("wl-paste"))
        self.x11 = not self.wayland and bool(os.environ.get("DISPLAY")) and bool(shutil.which("xclip"))

    @property
    def available(self):
        self._detect()
        return self.wayland or self.x11

    def start(self):
        self._detect()
        if not self.wayland or self.task:
            return
        self.task = asyncio.get_running_loop().create_task(self._watch())

    def stop(self):
        if self.task:
            self.task.cancel()
            self.task = None
        if self.proc and self.proc.returncode is None:
            try:
                self.proc.terminate()
            except ProcessLookupError:
                pass
        self.proc = None

    async def _watch(self):
        try:
            await self._watch_once()
        finally:
            if self.task is asyncio.current_task():
                self.task = None          # lets start() run a new watcher (wl-paste exited)
            if self.proc and self.proc.returncode is None:
                try:
                    self.proc.terminate()
                except ProcessLookupError:
                    pass

    async def _watch_once(self):
        # What is already copied when sharing starts is the baseline: it is not sent.
        before = self.last
        first = None
        try:
            first = await asyncio.create_subprocess_exec(
                "wl-paste", "--type", "text", "--no-newline",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            out, _ = await asyncio.wait_for(first.communicate(), 2)
            if self.last == before:       # a clip set from the PC meanwhile wins
                self.last = out.decode("utf-8", "replace") if out else None
        except (OSError, asyncio.TimeoutError):
            if first and first.returncode is None:
                try:
                    first.kill()
                except ProcessLookupError:
                    pass
                await first.wait()
        # wl-paste runs the command after every change (on some versions also at start), with the
        # text on stdin; base64 keeps each copy on one line.
        try:
            self.proc = await asyncio.create_subprocess_exec(
                "wl-paste", "--type", "text", "--watch", "sh", "-c", "head -c %d | base64 -w0; echo" % (CLIP_MAX + 1),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                limit=2 * CLIP_MAX + 4096)        # one base64 line per copy, up to ~1.4 MB
        except OSError as e:
            log.info("clipboard sync off: %s", e)
            return
        while True:
            try:
                line = await self.proc.stdout.readline()
            except ValueError:            # longer than the limit: skip this copy
                continue
            if not line:
                log.info("clipboard watcher exited; restarts on next use")
                break
            try:
                text = base64.b64decode(line.strip(), validate=True).decode("utf-8")
            except ValueError:
                continue
            if not text or len(text.encode()) > CLIP_MAX or text == self.last:
                continue
            self.last = text
            self.on_change(text)

    def set(self, text):
        if text == self.last or not self.available:
            return
        self.last = text
        cmd = ["wl-copy", "--type", "text/plain;charset=utf-8"] if self.wayland else \
              ["xclip", "-selection", "clipboard", "-in"]
        try:
            p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
            p.stdin.write(text.encode())
            p.stdin.close()
            _reap(p)
        except OSError as e:
            log.info("cannot set clipboard: %s", e)
