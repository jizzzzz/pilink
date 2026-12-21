# AGENTS.md

Guidance for AI coding agents (Codex, Claude Code, Copilot, Cursor and others) and for people working on
PiLink. Read this and [CONTRIBUTING.md](CONTRIBUTING.md) before changing code.

## What this is

PiLink is the Linux receiver for sharing a PC's keyboard, mouse, clipboard and files with a Raspberry Pi
(or any Linux box) over one encrypted link: a user service (`pilink.service`, UDP + TCP port 4260) that
injects input through `/dev/uinput`. The Windows sender is
[Pi Remote](https://github.com/jizzzzz/pi-remote-windows). Python 3.8+, runtime dependency
`cryptography` only (GTK via `gi` is optional, for the pairing window, tray and settings).

## Setup and tests

```sh
python3 -m pip install cryptography
python3 -m unittest discover -s tests
```

- The tests need no root, no `/dev/uinput` and no second machine; the end-to-end tests run the daemon
  against the reference client (`pilink/client.py`) on localhost. They take about 40 s.
- CI (`.github/workflows/tests.yml`) runs them on Python 3.11, 3.12 and 3.13 and checks that
  `docs/test-vectors.json` matches `python3 tools/gen_vectors.py`.
- Install on a Pi for a manual test: `./install.sh` (user service, udev rule); remove with `./uninstall.sh`.

## Layout

| Path | What |
| --- | --- |
| `pilink/daemon.py` | the receiver: discovery, pairing, sessions, rate limits |
| `pilink/crypto.py`, `pilink/wire.py` | handshake, keys and packet format (must match `docs/PROTOCOL.md`) |
| `pilink/injector.py`, `pilink/uinput.py` | input injection through `/dev/uinput` |
| `pilink/stream.py`, `pilink/transfers.py` | clipboard and file streams |
| `pilink/client.py` | reference PC side, used by the tests and as the base for a Linux sender (issue #2) |
| `pilink/cli.py` | the `pilink` command (`daemon`, `status`, `pair`, `devices`, `send`, `tray`, `settings` and more) |
| `packaging/` | systemd user service, udev rule, desktop files |
| `docs/PROTOCOL.md`, `docs/test-vectors.json` | the wire protocol and test vectors other clients check against |

## Rules

- **Protocol changes** update `docs/PROTOCOL.md`, `tools/gen_vectors.py` and `docs/test-vectors.json` in
  the same pull request; the Windows client depends on them.
- **Never log keystrokes, keys, MACs or clipboard contents.**
- **No polling loops in the daemon**: sleep until a packet or a timer that is actually needed (it runs on
  small Pis all day).
- Keep the receiver's dependencies to the standard library plus `cryptography`.
- Security-relevant changes (pairing, crypto, rate limits) need a test that shows the attack is refused;
  report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues.

## Picking an issue

Issues labelled [`good first issue`](https://github.com/jizzzzz/pilink/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
or [`help wanted`](https://github.com/jizzzzz/pilink/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22)
are open for contributors and describe the files to touch and when they are done. Test reports from
setups nobody has tried yet (issue #1) are just as welcome as code. Comment before starting.

## Pull requests

- One focused change per PR; `python3 -m unittest discover -s tests` must pass; tests for new behaviour.
- Say how you tested it: which tests, and which distro / desktop / Pi model if you ran it for real.
- AI-assisted pull requests are welcome when a person has reviewed and run the change; say so in the PR.
- By contributing you agree to release your work under the MIT licence.
