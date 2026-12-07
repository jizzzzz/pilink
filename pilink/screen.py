"""Best-effort size of the whole desktop in logical pixels (all monitors).

Only used to tell the PC how to scale pointer speed. Order: $PILINK_SCREEN=WxH, wlr-randr
(wlroots compositors), xrandr (X11 / XWayland), then 1920x1080.
"""
import os
import re
import subprocess

DEFAULT = (1920, 1080)


def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def parse_wlr_randr(text):
    boxes, cur = [], None

    def close():
        if cur and cur.get("enabled", True) and "mode" in cur:
            w, h = cur["mode"]
            if cur.get("transform", "normal") in ("90", "270", "flipped-90", "flipped-270"):
                w, h = h, w
            s = cur.get("scale", 1.0) or 1.0
            x, y = cur.get("pos", (0, 0))
            boxes.append((x, y, x + round(w / s), y + round(h / s)))

    for line in text.splitlines():
        if line and not line[0].isspace():
            close()
            cur = {}
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith("Enabled:"):
            cur["enabled"] = s.endswith("yes")
        elif "current" in s and "px" in s:
            m = re.match(r"(\d+)x(\d+) px", s)
            if m:
                cur["mode"] = (int(m.group(1)), int(m.group(2)))
        elif s.startswith("Position:"):
            m = re.match(r"Position:\s*(-?\d+),(-?\d+)", s)
            if m:
                cur["pos"] = (int(m.group(1)), int(m.group(2)))
        elif s.startswith("Transform:"):
            cur["transform"] = s.split(":", 1)[1].strip()
        elif s.startswith("Scale:"):
            try:
                cur["scale"] = float(s.split(":", 1)[1])
            except ValueError:
                pass
    close()
    if not boxes:
        return None
    return (max(b[2] for b in boxes) - min(b[0] for b in boxes),
            max(b[3] for b in boxes) - min(b[1] for b in boxes))


def desktop_size():
    env = os.environ.get("PILINK_SCREEN", "")
    m = re.fullmatch(r"(\d+)x(\d+)", env)
    if m:
        return int(m.group(1)), int(m.group(2))
    from .desktop import ensure_wayland_env
    if ensure_wayland_env():
        size = parse_wlr_randr(_run(["wlr-randr"]))
        if size:
            return size
    if os.environ.get("DISPLAY"):
        m = re.search(r"current (\d+) x (\d+)", _run(["xrandr", "--current"]))
        if m:
            return int(m.group(1)), int(m.group(2))
    return DEFAULT
