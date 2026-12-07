"""PiLink wire format: datagram framing, JSON messages and the input-state packet."""
import base64
import binascii
import json
import struct

from .crypto import MAGIC, T_JSON, T_SEALED

MAX_DATAGRAM = 1200

IN_CONTROL = 0x01
IN_PING = 0x02
IN_PONG = 0x03
IN_INPUT = 0x20

MAX_EVENTS = 8
MAX_DOWN = 16
_INPUT_HEAD = struct.Struct(">BBHHiiBB")
_EVENT = struct.Struct(">IHB")


def b64e(data):
    return base64.b64encode(data).decode("ascii")


def b64d(text, length=None):
    """Decodes standard Base64; returns None if malformed or not the expected length."""
    if not isinstance(text, str):
        return None
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    if length is not None and len(data) != length:
        return None
    return data


def pack_json(obj):
    return MAGIC + bytes([T_JSON]) + json.dumps(obj, separators=(",", ":")).encode()


def classify(datagram):
    """Returns ("json", dict), ("sealed", datagram) or (None, None)."""
    if len(datagram) < 4 or len(datagram) > MAX_DATAGRAM or datagram[:3] != MAGIC:
        return None, None
    kind = datagram[3]
    if kind == T_JSON:
        try:
            obj = json.loads(datagram[4:].decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return None, None
        if isinstance(obj, dict) and isinstance(obj.get("t"), str):
            return "json", obj
        return None, None
    if kind == T_SEALED:
        return "sealed", datagram
    return None, None


def clean_name(name, default="device"):
    if not isinstance(name, str):
        return default
    name = "".join(ch for ch in name if ch.isprintable()).strip()[:32]
    return name or default


# ---- inner messages ---------------------------------------------------------

def control(obj):
    return bytes([IN_CONTROL]) + json.dumps(obj, separators=(",", ":")).encode()


def parse_control(inner):
    try:
        obj = json.loads(inner[1:].decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) and isinstance(obj.get("t"), str) else None


class InputState:
    __slots__ = ("active", "x", "y", "wheel_v", "wheel_h", "buttons", "events", "down")

    def __init__(self, active=False, x=0, y=0, wheel_v=0, wheel_h=0, buttons=0, events=(), down=()):
        self.active = active
        self.x = x
        self.y = y
        self.wheel_v = wheel_v
        self.wheel_h = wheel_h
        self.buttons = buttons
        self.events = list(events)   # [(seq, code, value)]
        self.down = list(down)       # [code]

    def pack(self):
        events = self.events[-MAX_EVENTS:]
        down = self.down[:MAX_DOWN]
        out = [_INPUT_HEAD.pack(IN_INPUT, 1 if self.active else 0, self.x, self.y,
                                _wrap32(self.wheel_v), _wrap32(self.wheel_h),
                                self.buttons & 0x1F, len(events))]
        out += [_EVENT.pack(seq & 0xFFFFFFFF, code, value) for seq, code, value in events]
        out.append(bytes([len(down)]))
        out += [struct.pack(">H", c) for c in down]
        return b"".join(out)

    @classmethod
    def unpack(cls, inner):
        """Returns an InputState, or None if the packet is malformed."""
        try:
            kind, flags, x, y, wv, wh, buttons, n_ev = _INPUT_HEAD.unpack_from(inner, 0)
            if kind != IN_INPUT or n_ev > MAX_EVENTS:
                return None
            pos = _INPUT_HEAD.size
            events = []
            for _ in range(n_ev):
                seq, code, value = _EVENT.unpack_from(inner, pos)
                pos += _EVENT.size
                if value not in (0, 1):
                    return None
                events.append((seq, code, value))
            n_down = inner[pos]
            pos += 1
            if n_down > MAX_DOWN or len(inner) != pos + 2 * n_down:
                return None
            down = list(struct.unpack_from(">%dH" % n_down, inner, pos))
        except (struct.error, IndexError):
            return None
        return cls(bool(flags & 1), x, y, wv, wh, buttons & 0x1F, events, down)


def _wrap32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >= 1 << 31 else v


def delta32(new, old):
    """Signed difference of two wrapping int32 running totals."""
    return _wrap32(new - old)
