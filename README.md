# PiLink

Use your PC's keyboard and mouse on a Raspberry Pi, or any other Linux machine, over the local
network. It works with no fixed IP addresses, needs no router setup, and every packet is encrypted.

This repository is the **Linux receiver**. The PC side is a separate companion app that speaks the
same open protocol ([docs/PROTOCOL.md](docs/PROTOCOL.md)). Anyone can write a compatible client
by following the protocol doc and checking against the published test vectors.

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
- **Light.** One Python process with no polling loop. It wakes only for packets. Its only
  dependencies are `python3` and `python3-cryptography` (plus `python3-gi` for the pairing window).

## Install

From a clone (or an unpacked git bundle):

```sh
git clone <repo-url> pilink      # or: git clone pilink.bundle pilink
cd pilink
./install.sh                     # add --deps to install missing packages automatically
```

The installer:

- copies the program to `~/.local/share/pilink` and adds the `pilink` command to `~/.local/bin`;
- installs and starts the systemd user service `pilink.service` (desktop autostart on systems
  without systemd);
- uses sudo for a udev rule only if your user can't already create virtual input devices.

To remove it: `./uninstall.sh`. Add `--purge` to also delete keys and pairings.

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
pilink pair            pair another PC
pilink remove <id>     unpair (the first characters of the id are enough)
```

When you start sharing, the PC asks *Allow?*. After that, move the PC's pointer past the screen
edge on the side where this machine sits.

## Network

- Everything uses **UDP port 4260** on the receiver. The PC needs no open ports.
- If a firewall is on, allow it: `sudo ufw allow 4260/udp` or
  `sudo firewall-cmd --permanent --add-port=4260/udp && sudo firewall-cmd --reload`.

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

## Status

Version 0.1: discovery, pairing, the secure session and input are done and tested. Still to come:

- a tray icon for desktops other than Raspberry Pi OS;
- clipboard and file transfer over the PiLink channel.

## License

[MIT](LICENSE). Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report security
issues privately, as described in [SECURITY.md](SECURITY.md).
