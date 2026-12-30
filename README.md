# PiLink

[![license: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

Use your PC's keyboard and mouse on a Raspberry Pi, or any other Linux machine, over the local
network. It works with no fixed IP addresses, needs no router setup, and every packet is encrypted.

![Animation: the pointer leaves the Windows PC's screen, continues on the Raspberry Pi, and typing goes to the Pi's terminal](docs/images/demo.gif)

*Illustration of how sharing works, not a screen recording.*

This repository is the **Linux receiver**. The PC side is [PiRemote](https://github.com/jizzzzz/PiRemote),
a separate companion app that speaks the same open protocol ([docs/PROTOCOL.md](docs/PROTOCOL.md)).
Anyone can write a compatible client by following the protocol doc and checking against the
published test vectors.

## Features

- **Finds the Pi automatically.** The PC scans the network using IPv6 link-local multicast and IPv4
  broadcast. Addresses can change at any time: the connection follows the device's key, not its IP.
- **Simple, safe pairing.** Type a 4-digit one-time code shown on the Pi, then confirm the same
  fingerprint on both screens. Nothing is saved unless both sides press **Matches**.
- **Locked down after pairing.**
  - Each connection is a mutual Ed25519 handshake.
  - Traffic is encrypted with ChaCha20-Poly1305, with replay protection.
  - Keys rotate every 2 minutes.
  - The receiver is silent to anything it hasn't paired with.
- **Works on any Linux.** Input is injected through the kernel's `/dev/uinput`, so it works on
  Wayland (any compositor), X11 and the console.
- **No lost or stuck keys on Wi-Fi.** Every input packet repeats the recent key events and carries
  the full set of keys held down. Everything is released if the PC goes quiet.
- **Clipboard sync while sharing** (text, Wayland; X11 receive only), **files in both directions**
  (*Send to PC* in the tray menu, the file manager or `pilink send`), and **touchpad gestures**
  mapped to local actions in `~/.config/pilink/gestures.json`.
- **System tray icon** on any desktop with a tray (Raspberry Pi OS, KDE, Xfce, LXQt, Cinnamon, MATE,
  Budgie, waybar; GNOME with the AppIndicator extension): click to share or stop, right-click for
  Pair a PC, Send files, received files and paired devices. Started at login. **PiLink** in the app
  menu starts it, opens pairing when no PC is paired yet, or shows how it is connected.
  An optional GPIO push button toggles sharing too. Panels that host GTK widgets can embed
  `pilink.panel.PanelButton` instead.
- **Light.** One Python process with no polling loop. It wakes only for packets. Its only
  dependencies are `python3` and `python3-cryptography` (plus `python3-gi` for the pairing window).

## Install

You need two parts: this receiver on the Pi or Linux machine, and
[Pi Remote](https://github.com/jizzzzz/PiRemote/releases/latest) on the Windows PC.

```sh
git clone https://github.com/jizzzzz/pilink
cd pilink
./install.sh                     # add --deps to install missing packages automatically
```

The installer:

- copies the program to `~/.local/share/pilink` and adds the `pilink` command to `~/.local/bin`;
- installs and starts the systemd user service `pilink.service` (desktop autostart on systems
  without systemd);
- uses sudo for a udev rule only if your user can't already create virtual input devices.

To remove it: `./uninstall.sh`. Add `--purge` to also delete keys and pairings.

### Debian package

On Raspberry Pi OS, Debian and Ubuntu you can build and install a package instead:

```sh
packaging/build-deb.sh
sudo apt install ./dist/pilink_*_all.deb
systemctl --user enable --now pilink      # as your normal user, not root
```

If you used `./install.sh` before, run `./uninstall.sh` first: its per-user copy would take priority over
the package. Your keys and pairings in `~/.config/pilink` are kept, also when you remove the package.

## Pairing a PC

1. On the PC: **Find devices**, then **Pair** next to this machine.
2. A window on the Linux machine shows a 4-digit code. Type it on the PC.
3. Both screens show a fingerprint such as `7F3A-92C1-0B8E-D45F`. Press **Matches** on both, only
   if they're identical.

Pairing is open until the first PC is paired. After that it's closed, and you reopen it for
2 minutes with `pilink pair`. That command also works without a desktop: it shows the code and
asks for the fingerprint confirmation in the terminal.

Three wrong codes lock pairing for a minute.

## Use

```text
pilink status          pairing state, sharing, paired devices
pilink share | stop    ask the PC to share its keyboard and mouse / stop
pilink toggle          for a panel button or hotkey
pilink tray            the system tray icon (started at login; --open = what the app menu does)
pilink pair            pair another PC
pilink remove <id>     unpair (the first characters of the id are enough)
pilink send FILE...    offer files to the connected PC
pilink reset           forget all PCs and start setup again (--identity: also a new key)
```

When you start sharing, the PC asks *Allow?*. After that, move the PC's pointer past the screen
edge on the side where this machine sits.

## Network

- Everything uses **port 4260** on the receiver: UDP for discovery, pairing and input, and TCP for
  clipboard and file data. The PC needs no open ports.
- If a firewall is on, allow it: `sudo ufw allow 4260` (UDP and TCP) or
  `sudo firewall-cmd --permanent --add-port=4260/udp --add-port=4260/tcp && sudo firewall-cmd --reload`.

## Files

| Path | What |
|---|---|
| `~/.config/pilink/identity.key` | this machine's private key (mode 600, never leaves the machine) |
| `~/.config/pilink/peers.json` | paired PCs: public key, name, fingerprint (mode 600) |
| `$XDG_RUNTIME_DIR/pilink.sock` | local control socket (this user only) |

Logs: `journalctl --user-unit pilink`. Pairings, wrong codes and rejected handshakes are logged.
Keystrokes never are.

## Development

```sh
python3 -m unittest discover -s tests     # unit and end-to-end tests (no uinput needed)
python3 -m pilink daemon --dry-run -v     # full protocol, logs input instead of injecting it
python3 tools/gen_vectors.py              # regenerate docs/test-vectors.json
```

| File | Role |
|---|---|
| `pilink/crypto.py` | every key derivation and the encrypted session |
| `pilink/wire.py` | framing and the input packet |
| `pilink/daemon.py` | the receiver |
| `pilink/injector.py`, `pilink/uinput.py` | input injection |
| `pilink/client.py` | reference PC side, used by the tests |
| `pilink/prompt.py` | GTK pairing window |
| `pilink/tray.py` | system tray icon (StatusNotifierItem + dbusmenu over D-Bus) |
| `pilink/panel.py` | GTK panel button for panels that embed widgets; GPIO button |
| `pilink/stream.py` | encrypted TCP channel for clipboard and files |
| `pilink/desktop.py`, `pilink/transfers.py`, `pilink/gestures.py` | clipboard, file offers, gestures |

## Status

Version 0.1: discovery, pairing, the secure session, input, clipboard, files, gestures, the system
tray icon and the app-menu entry are done and tested. Desktops without any tray (plain GNOME)
still have the app-menu entry and the `pilink` command.

## License

[MIT](LICENSE). Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report security
issues privately, as described in [SECURITY.md](SECURITY.md).
