"""Applies PiLink input-state packets to virtual devices (or a log in dry-run mode).

Each packet carries the last key events (with sequence numbers) plus the full set of keys and
buttons held, so a lost packet neither drops a keystroke nor leaves a key stuck.
"""
import logging

from . import uinput
from .wire import delta32

log = logging.getLogger("pilink.input")


class LogSink:
    """Dry-run: logs evdev codes, injects nothing."""

    def key(self, code, value):
        log.info("key %d %s", code, "down" if value else "up")

    def button(self, code, value):
        log.info("button 0x%x %s", code, "down" if value else "up")

    def move(self, x, y):
        log.debug("move %d %d", x, y)

    def wheel(self, v, h):
        log.info("wheel v=%d h=%d", v, h)

    def flush(self):
        pass

    def close(self):
        pass


class UinputSink:
    """Opens the two virtual devices; closed again when sharing stops."""

    def __init__(self):
        self.kbd = uinput.keyboard()
        try:
            self.ptr = uinput.pointer()
        except OSError:
            self.kbd.close()
            raise
        self._acc = [0, 0]      # hi-res remainder for legacy wheel notches (v, h)

    def key(self, code, value):
        self.kbd.emit(uinput.EV_KEY, code, value)

    def button(self, code, value):
        self.ptr.emit(uinput.EV_KEY, code, value)

    def move(self, x, y):
        self.ptr.emit(uinput.EV_ABS, uinput.ABS_X, x)
        self.ptr.emit(uinput.EV_ABS, uinput.ABS_Y, y)

    def wheel(self, v, h):
        for i, (amount, hires, legacy) in enumerate(
                ((v, uinput.REL_WHEEL_HI_RES, uinput.REL_WHEEL),
                 (h, uinput.REL_HWHEEL_HI_RES, uinput.REL_HWHEEL))):
            if not amount:
                continue
            self.ptr.emit(uinput.EV_REL, hires, amount)
            self._acc[i] += amount
            notches = int(self._acc[i] / 120)
            if notches:
                self._acc[i] -= notches * 120
                self.ptr.emit(uinput.EV_REL, legacy, notches)

    def flush(self):
        self.kbd.sync()
        self.ptr.sync()

    def close(self):
        self.kbd.close()
        self.ptr.close()


class Injector:
    def __init__(self, sink):
        self.sink = sink
        self.keys = set()
        self.buttons = 0
        self.pos = None
        self.wheel = None        # last (v_total, h_total)
        self.last_seq = None
        self.primed = False      # False: the next packet's event history may be stale
        self.boot = None

    def reset_stream(self, boot, fresh=False):
        """A new PC app instance (hello with a new boot id): sequence numbers restart.
        fresh=True when the boot id was seen to change: the new instance has no old keystrokes,
        so its first events are applied."""
        if boot != self.boot:
            self.boot = boot
            self.release_all()
            self.last_seq = None
            self.primed = fresh
            self.wheel = None

    def resume(self, boot, last_seq):
        """Carries the last applied sequence number over from an earlier share with this PC."""
        if boot == self.boot and last_seq is not None:
            self.last_seq = last_seq
            self.primed = True

    def _skip_events(self, st):
        """Marks the packet's key events as seen without applying them."""
        for seq, _code, _value in st.events:
            if self.last_seq is None or ((seq - self.last_seq) & 0xFFFFFFFF) < 0x80000000:
                self.last_seq = seq

    def apply(self, st):
        sink = self.sink
        if not st.active:
            # Keys typed while the pointer is on the PC repeat in later packets: never replay them
            # here, and forget the wheel total so scrolling done on the PC is not replayed either.
            self._skip_events(st)
            self.primed = True
            self.wheel = None
            self.release_all()
            return
        if not self.primed:
            # First packet of this share with nothing known about the PC's sequence: its event
            # history may be keystrokes from an earlier share (or from before a daemon restart).
            # Held keys still come through the down snapshot.
            self._skip_events(st)
            self.primed = True
        # 1. key events not yet applied, in order
        for seq, code, value in st.events:
            if self.last_seq is not None and ((seq - self.last_seq) & 0xFFFFFFFF) >= 0x80000000:
                continue                   # seq <= last_seq (wrapping compare): already applied
            if self.last_seq is not None and seq == self.last_seq:
                continue
            self.last_seq = seq
            if not 1 <= code <= uinput.KEY_MAX_SENT:
                continue
            if value and code not in self.keys:
                self.keys.add(code)
                sink.key(code, 1)
            elif not value and code in self.keys:
                self.keys.discard(code)
                sink.key(code, 0)
        # 2. reconcile with the snapshot of held keys
        held = {c for c in st.down if 1 <= c <= uinput.KEY_MAX_SENT}
        for code in sorted(self.keys - held):
            self.keys.discard(code)
            sink.key(code, 0)
        for code in sorted(held - self.keys):
            self.keys.add(code)
            sink.key(code, 1)
        # 3. pointer, buttons, wheel
        if self.pos != (st.x, st.y):
            self.pos = (st.x, st.y)
            sink.move(st.x, st.y)
        changed = self.buttons ^ st.buttons
        for bit, code in enumerate(uinput.BUTTONS):
            if changed >> bit & 1:
                sink.button(code, st.buttons >> bit & 1)
        self.buttons = st.buttons
        if self.wheel is not None:
            dv, dh = delta32(st.wheel_v, self.wheel[0]), delta32(st.wheel_h, self.wheel[1])
            # ignore absurd jumps (e.g. a restarted counter we did not hear about)
            if abs(dv) <= 120 * 50 and abs(dh) <= 120 * 50 and (dv or dh):
                sink.wheel(dv, dh)
        self.wheel = (st.wheel_v, st.wheel_h)
        sink.flush()

    def press_combo(self, codes):
        """Presses codes in order (gestures). Returns the release step; call it ~20 ms later."""
        pressed = [c for c in codes if c not in self.keys]
        for c in pressed:
            self.sink.key(c, 1)
        self.sink.flush()

        def release():
            for c in reversed(pressed):
                if c not in self.keys:
                    self.sink.key(c, 0)
            self.sink.flush()
        return release

    def press_button(self, code):
        if self.buttons >> uinput.BUTTONS.index(code) & 1:
            return lambda: None
        self.sink.button(code, 1)
        self.sink.flush()

        def release():
            self.sink.button(code, 0)
            self.sink.flush()
        return release

    def zoom(self, notches):
        release = self.press_combo([29])           # Ctrl + wheel
        self.sink.wheel(120 * notches, 0)
        self.sink.flush()
        return release

    def release_all(self):
        sink = self.sink
        for code in sorted(self.keys):
            sink.key(code, 0)
        self.keys.clear()
        for bit, code in enumerate(uinput.BUTTONS):
            if self.buttons >> bit & 1:
                sink.button(code, 0)
        self.buttons = 0
        sink.flush()

    def close(self):
        self.release_all()
        self.sink.close()
