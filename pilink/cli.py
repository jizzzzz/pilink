"""`pilink` command line: run the daemon or talk to it over its control socket."""
import argparse
import json
import logging
import socket
import sys
import time

from . import __version__
from .daemon import PORT, run, runtime_socket_path


def request(obj, path=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path or runtime_socket_path())
    except OSError:
        sys.exit("PiLink daemon is not running (start it: systemctl --user start pilink)")
    f = s.makefile("rwb")
    f.write((json.dumps(obj) + "\n").encode())
    f.flush()
    return s, f, json.loads(f.readline())


def locked_request(obj):
    """A command that needs the Settings password when PiLink Settings are locked."""
    s, f, resp = request(obj)
    if resp.get("locked"):
        import getpass
        for _ in range(3):
            pw = getpass.getpass("PiLink settings are locked. Password: ")
            s, f, resp = request(dict(obj, password=pw))
            if not resp.get("locked"):
                break
            print("Wrong password.", file=sys.stderr)
        else:
            sys.exit("Not changed.")
    return s, f, resp


def show_status(st):
    print("%s  (id %s, UDP %d)%s" % (st["name"], st["id"][:8], st["port"], "  [dry-run]" if st.get("dry_run") else ""))
    if st.get("pair_locked"):
        print("Pairing: locked for a minute after wrong codes")
    elif st.get("pairing_open"):
        left = st.get("pair_window_left")
        print("Pairing: OPEN" + (" (%d s left)" % left if left else " (no PC paired yet)"))
    else:
        print("Pairing: closed")
    if st.get("settings_locked"):
        print("Settings: locked (password needed to pair, remove or reset)")
    print("Sharing: %s%s" % (st["share"], " with " + st["share_peer"] if st.get("share_peer") else ""))
    if not st["peers"]:
        print("Paired devices: none")
    for p in st["peers"]:
        print("  %s  %-24s %s  %s" % (p["id"][:8], p["name"], p["fp"],
                                      "connected (%s)" % p["addr"] if p["connected"] else "offline"))


def pair_terminal():
    """Opens the pairing window and walks through it in the terminal (works headless)."""
    s, f, st = locked_request({"cmd": "pair"})
    print("Pairing open for 2 minutes on %s. On the PC: Find devices > Pair." % st["name"])
    s2, f2, _ = request({"cmd": "watch", "ui": True})
    shown = set()
    try:
        for line in f2:
            ev = json.loads(line)
            if ev.get("event") == "pair":
                stage = ev.get("stage")
                if stage == "code" and "code" not in shown:
                    shown.add("code")
                    print("\n%s wants to pair. Type this code on the PC:   %s\n" % (ev["name"], " ".join(ev["code"])))
                elif stage == "confirm" and not ev.get("local_ok") and "fp" not in shown:
                    shown.add("fp")
                    print("Fingerprint:  %s" % ev["fp"])
                    ans = input("Does the PC show the same fingerprint? [y/N] ").strip().lower()
                    f2.write((json.dumps({"cmd": "pair_confirm" if ans == "y" else "pair_cancel"}) + "\n").encode())
                    f2.flush()
                    if ans == "y":
                        print("Waiting for the PC to confirm...")
                elif stage == "done":
                    print("Paired with %s." % ev["name"])
                    return 0
                elif stage == "failed":
                    print("Pairing failed: %s" % ev.get("reason"))
                    return 1
            elif ev.get("event") == "status" and not ev.get("pairing_open") and not ev.get("pairing") \
                    and "code" not in shown:
                print("Pairing window closed.")
                return 1
    except KeyboardInterrupt:
        request({"cmd": "pair_cancel"})
        request({"cmd": "pair_close"})
        return 1
    return 1


def _set_proc_name(name):
    """Gives the long-running processes their own name instead of "python3", so low-memory
    killers (earlyoom --avoid) and process lists can tell them apart."""
    try:
        import ctypes
        ctypes.CDLL(None, use_errno=True).prctl(15, name.encode()[:15], 0, 0, 0)   # PR_SET_NAME
    except (OSError, AttributeError):
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pilink", description="PiLink: use a PC's keyboard and mouse on this Linux machine.")
    ap.add_argument("--version", action="version", version="pilink " + __version__)
    sub = ap.add_subparsers(dest="cmd")
    d = sub.add_parser("daemon", help="run the receiver (normally started by systemd)")
    d.add_argument("--dry-run", action="store_true", help="log received input instead of injecting it")
    d.add_argument("--port", type=int, default=PORT)
    d.add_argument("--no-ui", action="store_true", help="never open the pairing window")
    d.add_argument("-v", "--verbose", action="store_true")
    sub.add_parser("status", help="show pairing, sharing and paired devices")
    sub.add_parser("pair", help="open pairing for 2 minutes and confirm it in this terminal")
    sub.add_parser("share", help="ask the PC to start sharing")
    sub.add_parser("stop", help="stop sharing")
    sub.add_parser("toggle", help="share / stop (for a panel button or hotkey)")
    sub.add_parser("devices", help="list paired devices")
    sd = sub.add_parser("send", help="offer files to the connected PC (Send to PC)")
    sd.add_argument("files", nargs="+")
    r = sub.add_parser("remove", help="unpair a device")
    r.add_argument("id", help="device id (the first characters are enough)")
    rs = sub.add_parser("reset", help="forget all paired PCs and start setup from the beginning")
    rs.add_argument("--identity", action="store_true", help="also make a new identity key (new fingerprint)")
    rs.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    sub.add_parser("prompt", help="open the graphical pairing window")
    sub.add_parser("settings", help="open the Settings window (PC permissions, push button, lock)")
    tr = sub.add_parser("tray", help="show the PiLink icon in the system tray (started at login)")
    tr.add_argument("--open", action="store_true", help="from the app menu: start PiLink, pair or show its state")
    args = ap.parse_args(argv)
    if argv is None and args.cmd in ("daemon", "tray"):
        _set_proc_name("pilink" if args.cmd == "daemon" else "pilink-tray")

    if args.cmd == "daemon":
        logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                            format="%(levelname)s %(name)s: %(message)s")
        run(port=args.port, dry_run=args.dry_run, launch_ui=not args.no_ui)
        return 0
    if args.cmd == "pair":
        return pair_terminal()
    if args.cmd == "tray":
        from .tray import main as tray_main
        return tray_main(["--open"] if args.open else [])
    if args.cmd == "settings":
        from .settings_window import main as settings_main
        return settings_main()
    if args.cmd == "prompt":
        from .prompt import main as prompt_main
        return prompt_main()
    if args.cmd in (None, "status", "devices"):
        _s, _f, st = request({"cmd": "status"})
        show_status(st)
        return 0
    if args.cmd == "reset":
        if not args.yes:
            what = "all paired PCs" + (" and this machine's identity key" if args.identity else "")
            if input("Forget %s? Each PC must pair again. [y/N] " % what).strip().lower() != "y":
                return 1
        _s, _f, resp = locked_request({"cmd": "reset", "identity": args.identity})
        print("Forgot: %s" % (", ".join(resp.get("removed") or []) or "nothing"))
        print("Pairing is open: on the PC choose Find devices > Pair.")
        return 0
    if args.cmd == "send":
        import os
        _s, _f, resp = request({"cmd": "send", "paths": [os.path.abspath(p) for p in args.files]})
        if resp.get("ok"):
            print("Offered %d file(s) to the PC%s." % (resp["queued"], "" if resp["connected"]
                  else "; no PC is connected now, it will be offered when one connects"))
            return 0
    elif args.cmd == "remove":
        _s, _f, resp = locked_request({"cmd": "remove", "id": args.id})
    else:
        _s, _f, resp = request({"cmd": args.cmd})
    if not resp.get("ok"):
        print("Error: %s" % resp.get("error", "failed"), file=sys.stderr)
        return 1
    print(resp.get("removed") and "Removed %s" % resp["removed"] or "OK (%s)" % resp.get("share", "done"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
