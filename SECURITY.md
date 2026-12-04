# Security policy

PiLink injects keyboard and mouse input, so security problems matter. Thank you for reporting them
responsibly.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub:
**Security → Report a vulnerability** on this repository. Include:

- what an attacker can do, and from where (same Wi-Fi, already paired, local user...);
- the steps or a minimal proof of concept;
- the PiLink version (`pilink --version`) and your distribution.

You should get an answer within 7 days. Fixes are released as soon as they are ready, and
reporters are credited unless they prefer not to be.

## Scope

In scope:

- the protocol ([docs/PROTOCOL.md](docs/PROTOCOL.md)): discovery, pairing, handshake, session
  encryption;
- the receiver daemon, the installer and the local control socket.

Out of scope: an attacker who already has your user account on the receiver, or who has a paired
PC's private key.

## Design summary

- Pairing uses a 4-digit one-time code (one guess per attempt; 3 failures lock pairing for a
  minute) plus a fingerprint the user confirms on both screens. The commit-then-reveal step stops
  a man in the middle from choosing keys that produce a matching fingerprint.
- Sessions: a mutual Ed25519-signed X25519 handshake, then ChaCha20-Poly1305 with per-direction
  keys, a 1024-packet replay window, and a rekey every 120 s.
- The receiver does not answer unpaired devices (discovery replies need a tag only paired
  devices can compute).
