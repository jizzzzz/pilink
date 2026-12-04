"""Minimal /dev/uinput wrapper (no third-party modules).

uinput is in every Linux kernel, so injected input works the same on Wayland (any compositor),
X11 and the console. The kernel stamps each event with its own monotonic time.
"""
import fcntl
import os
import struct

EV_SYN, EV_KEY, EV_REL, EV_ABS = 0, 1, 2, 3
SYN_REPORT = 0
REL_HWHEEL, REL_WHEEL, REL_WHEEL_HI_RES, REL_HWHEEL_HI_RES = 6, 8, 11, 12
ABS_X, ABS_Y = 0, 1
BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA = 0x110, 0x111, 0x112, 0x113, 0x114
BUTTONS = (BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA)   # bit order of the packet
KEY_MAX_SENT = 255      # keyboard keys we accept (evdev KEY_ESC=1 .. 255)
BUS_VIRTUAL = 0x06
ABS_MAX = 65535

_SETUP = struct.Struct("HHHH80sI")             # struct uinput_setup
_ABS_SETUP = struct.Struct("HHiiiiii")         # struct uinput_abs_setup (code, pad, absinfo)
_EVENT = struct.Struct("llHHi")                # struct input_event (native timeval)


def _ioc(direction, nr, size):
    return (direction << 30) | (size << 16) | (ord("U") << 8) | nr


UI_DEV_CREATE = _ioc(0, 1, 0)
UI_DEV_DESTROY = _ioc(0, 2, 0)
UI_DEV_SETUP = _ioc(1, 3, _SETUP.size)
UI_ABS_SETUP = _ioc(1, 4, _ABS_SETUP.size)
UI_SET_EVBIT = _ioc(1, 100, 4)
UI_SET_KEYBIT = _ioc(1, 101, 4)
UI_SET_RELBIT = _ioc(1, 102, 4)
UI_SET_ABSBIT = _ioc(1, 103, 4)


class Device:
    def __init__(self, name, product, keys=(), rels=(), abs_axes=()):
        self.fd = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if keys:
                fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_KEY)
                for code in keys:
                    fcntl.ioctl(self.fd, UI_SET_KEYBIT, code)
            if rels:
                fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_REL)
                for code in rels:
                    fcntl.ioctl(self.fd, UI_SET_RELBIT, code)
            if abs_axes:
                fcntl.ioctl(self.fd, UI_SET_EVBIT, EV_ABS)
                for code in abs_axes:
                    fcntl.ioctl(self.fd, UI_SET_ABSBIT, code)
                    fcntl.ioctl(self.fd, UI_ABS_SETUP, _ABS_SETUP.pack(code, 0, 0, 0, ABS_MAX, 0, 0, 0))
            fcntl.ioctl(self.fd, UI_DEV_SETUP,
                        _SETUP.pack(BUS_VIRTUAL, 0x504C, product, 1, name.encode()[:79], 0))
            fcntl.ioctl(self.fd, UI_DEV_CREATE)
        except OSError:
            os.close(self.fd)
            raise
        self._buf = []

    def emit(self, etype, code, value):
        self._buf.append(_EVENT.pack(0, 0, etype, code, value))

    def sync(self):
        if not self._buf:
            return
        self._buf.append(_EVENT.pack(0, 0, EV_SYN, SYN_REPORT, 0))
        data = b"".join(self._buf)
        self._buf.clear()
        try:
            os.write(self.fd, data)
        except BlockingIOError:
            pass

    def close(self):
        if self.fd is None:
            return
        try:
            fcntl.ioctl(self.fd, UI_DEV_DESTROY)
        except OSError:
            pass
        os.close(self.fd)
        self.fd = None


def keyboard():
    return Device("PiLink keyboard", 1, keys=range(1, KEY_MAX_SENT + 1))


def pointer():
    """Absolute pointer (like a VM tablet): libinput maps 0..65535 onto the whole desktop."""
    return Device("PiLink pointer", 2, keys=BUTTONS,
                  rels=(REL_WHEEL, REL_HWHEEL, REL_WHEEL_HI_RES, REL_HWHEEL_HI_RES),
                  abs_axes=(ABS_X, ABS_Y))
