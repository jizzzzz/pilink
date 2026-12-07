"""Optional Raspberry Pi push button that toggles sharing (libgpiod 1.x Python bindings).

Wiring: a normally-open button between the chosen GPIO and a ground pin. The internal pull-up
is enabled, so no resistor or power pin is needed. Edge events wake the GLib main loop (no
polling) and are debounced for 40 ms.
"""
import glob
import os
import re
import shutil
import subprocess
import sys

from gi.repository import GLib

from .settings import HEADER_PIN, PI_CHIPS, is_raspberry_pi

CONSUMER = "pilink-toggle"


def _open_chip():
    import gpiod
    for label in PI_CHIPS:
        try:
            return gpiod.Chip(label, gpiod.Chip.OPEN_BY_LABEL)
        except (OSError, ValueError):
            continue
    raise OSError("no Raspberry Pi GPIO controller found")


def _pin_functions():
    """{gpio: function} from Raspberry Pi OS's `pinctrl` (e.g. "ip", "op", "no", "a3")."""
    if not shutil.which("pinctrl"):
        return {}
    try:
        out = subprocess.run(["pinctrl", "get", ",".join(str(g) for g in HEADER_PIN)],
                             capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    funcs = {}
    for line in out.splitlines():
        m = re.match(r"\s*(\d+):\s*(\S+)\s.*?//\s*\S+\s*=\s*(.*)$", line)
        if m:
            funcs[int(m.group(1))] = (m.group(2), m.group(3).strip())
    return funcs


def pins():
    """Header GPIOs with their state: [(gpio, header_pin, state, detail)].

    state: "free", "ours" (this button), or "busy" (used by I2C/UART/SPI or another program).
    Empty on machines that are not a Raspberry Pi or without the gpiod bindings.
    """
    if not is_raspberry_pi():
        return []
    try:
        chip = _open_chip()
    except (ImportError, OSError):
        return []
    funcs = _pin_functions()
    fallback_busy = set()
    if not funcs:                      # no pinctrl: guess from the enabled interfaces
        if os.path.exists("/dev/i2c-1"):
            fallback_busy |= {2, 3}
        if os.path.exists("/dev/serial0"):
            fallback_busy |= {14, 15}
        if glob.glob("/dev/spidev0.*"):
            fallback_busy |= {7, 8, 9, 10, 11}
    out = []
    try:
        for g in sorted(HEADER_PIN, key=lambda g: HEADER_PIN[g]):
            line = chip.find_line("GPIO%d" % g)
            if line is None:
                continue
            consumer = line.consumer() if line.is_used() else None
            func, name = funcs.get(g, ("", ""))
            if consumer == CONSUMER:
                out.append((g, HEADER_PIN[g], "ours", ""))
            elif consumer:
                out.append((g, HEADER_PIN[g], "busy", "used by %s" % consumer))
            elif func and func not in ("ip", "no"):
                out.append((g, HEADER_PIN[g], "busy", name if func != "op" else "output"))
            elif g in fallback_busy:
                out.append((g, HEADER_PIN[g], "busy", "interface enabled"))
            else:
                out.append((g, HEADER_PIN[g], "free", ""))
    finally:
        chip.close()
    return out


def attach(gpio, on_press, on_lost=None):
    """Watch the button on `gpio`; on_press() runs in the GLib main loop. on_lost() runs if the
    line fails later (it is then released), so the caller can attach it again.

    Returns (detach, None) on success or (None, error text)."""
    chip = None
    try:
        import gpiod
        chip = _open_chip()
        line = chip.find_line("GPIO%d" % int(gpio))
        if line is None:
            raise ValueError("GPIO%d is not on this controller" % gpio)
        line.request(consumer=CONSUMER, type=gpiod.LINE_REQ_EV_BOTH_EDGES,
                     flags=gpiod.LINE_REQ_FLAG_BIAS_PULL_UP)
        pressed = line.get_value() == 0
    except (ImportError, OSError, ValueError, AttributeError) as exc:
        if chip is not None:
            chip.close()
        msg = "pin in use by another program" if getattr(exc, "errno", None) == 16 else str(exc)
        print("PiLink GPIO%s button unavailable: %s" % (gpio, msg), file=sys.stderr)
        return None, msg
    timer = watch = 0

    def detach(*_):
        nonlocal timer, watch, chip
        if timer:
            GLib.source_remove(timer)
            timer = 0
        if watch:
            GLib.source_remove(watch)
            watch = 0
        if chip is not None:
            try:
                line.release()
            except (OSError, AttributeError):
                pass
            chip.close()
            chip = None

    def lost():
        detach()
        if on_lost:
            GLib.idle_add(lambda: on_lost() and False)

    def settled():
        nonlocal timer, pressed
        timer = 0
        try:
            down = line.get_value() == 0
        except OSError:
            lost()
            return False
        if down != pressed:
            pressed = down
            if down:
                on_press()
        return False

    def edge(_fd, condition):
        nonlocal timer, watch
        if condition & (GLib.IO_ERR | GLib.IO_HUP | GLib.IO_NVAL):
            watch = 0                    # returning False removes this source
            lost()
            return False
        try:
            line.event_read_multiple()
        except OSError:
            watch = 0
            lost()
            return False
        if timer:
            GLib.source_remove(timer)
        timer = GLib.timeout_add(40, settled)       # debounce
        return True

    watch = GLib.io_add_watch(line.event_get_fd(), GLib.PRIORITY_DEFAULT,
                              GLib.IO_IN | GLib.IO_ERR | GLib.IO_HUP | GLib.IO_NVAL, edge)
    return detach, None
