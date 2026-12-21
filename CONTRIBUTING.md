# Contributing

Contributions are welcome. Please keep PiLink small: the receiver depends only on Python 3.8+ and
`cryptography` (plus optional GTK for the pairing window), and runs well on a Raspberry Pi.

- **Run the tests** before sending a pull request: `python3 -m unittest discover -s tests`.
  They need no root and no `/dev/uinput`.
- **Protocol changes** must update [docs/PROTOCOL.md](docs/PROTOCOL.md), `tools/gen_vectors.py`
  and `docs/test-vectors.json` (`python3 tools/gen_vectors.py`) in the same pull request. Other
  clients depend on them.
- **Never log keystrokes, keys or MACs.**
- **No polling loops in the daemon.** It should sleep until a packet or a timer that is actually
  needed.
- Code style: standard library first, clear names, comments that explain why.

Setup, layout and the full rules are also in [AGENTS.md](AGENTS.md) (for people and AI agents).

By contributing you agree that your contribution is released under the MIT License.
