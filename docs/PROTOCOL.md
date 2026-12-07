# PiLink protocol, version 1

This is the wire protocol between a **PC** (the side whose keyboard and mouse are shared, for example
the Windows companion app) and the **receiver** (this Linux program). `pilink/client.py` is a
reference PC-side implementation and `docs/test-vectors.json` holds known-answer values for every
derivation. A client must reproduce the vectors exactly.

Design rules: no fixed IP addresses (devices are found by discovery and identified by keys), the PC
always initiates (so it needs no inbound firewall rule), and the receiver never answers devices
it has not paired with.

## 1. Transport

- **UDP port 4260** on the Linux side, used for everything. The PC uses any source port.
- Every datagram starts with the 3 ASCII bytes `PL1`, followed by one **type** byte:
  - `0x01`: plaintext JSON (discovery, pairing, handshake). The rest of the datagram is UTF-8 JSON.
  - `0x10`: encrypted session packet (section 5).
- Max datagram size: 1200 bytes. Ignore datagrams that don't start with `PL1`, and unknown types.
- **JSON rules:** binary values are **standard Base64 with padding**. Unknown fields must be ignored.
  Every JSON message has `"t"` (its type).
- **Crypto building blocks:** X25519, Ed25519, SHA-256, HMAC-SHA256, HKDF-SHA256 (RFC 5869) and
  ChaCha20-Poly1305 (RFC 8439).
- **Notation:** `||` is byte concatenation. Labels such as `"PILINK-COMMIT1"` are their ASCII bytes
  with no terminator. `H()` is SHA-256. Integers are big-endian.

## 2. Identity

- On first run, the PC generates an **Ed25519 identity key pair** and keeps it forever. A new key is
  made only on "Reset identity", which unpairs everything.
- **Device ID** = first 16 bytes of `H(identity_public_key)`.
- **Device name** = the Windows computer name, editable in settings, up to 32 characters.

## 3. Discovery (finding the Pi with no IP)

Send this message **at the same time on every active interface**:

- to **IPv6 link-local multicast** `ff02::1` port 4260, with the interface scope id set;
- to **IPv4 broadcast** `255.255.255.255:4260`;
- to each interface's **directed broadcast** (for example `192.168.1.255:4260`).

```json
{"t":"discover","nonce":"<16 random bytes>","tags":["<16 bytes>", ...]}
```

- `tags` contains one tag per Pi this PC is already paired with:
  `tag = HMAC(dk, "PILINK-DISC1" || nonce)[0:16]`, where `dk` is that Pi's discovery key from
  pairing (section 4). When nothing is paired, send an empty list.
- Resend every 1 s while the scan window is open. Stop after 5 s, or when everything known has been
  found.

**The Pi replies by unicast** to the sender's address and port. It replies **only** in two cases:

- **Pairing open on the Pi:**
  ```json
  {"t":"here","nonce":"<echo>","name":"raspberrypi","id":"<Pi device ID>","pairing":true}
  ```
- **A tag matched one of its paired PCs** (pairing closed):
  ```json
  {"t":"here","nonce":"<echo>","rtag":"<HMAC(dk, "PILINK-DISC1-R" || nonce)[0:16]>"}
  ```
  The PC checks `rtag` against each of its stored `dk` values to know which paired Pi answered.
  No name or ID is sent in this case.

When pairing is open **and** a tag matched, the reply has both forms in one message
(`name`, `id`, `"pairing":true` **and** `rtag`). Treat that Pi as already paired.

If nothing matches, the Pi does not answer at all. If a scan finds nothing, show:
*"No PiLink device found. Make sure the Pi is on the same network. To pair a new PC, run
`pilink pair` on the Pi."* Remember the source address of a valid reply,
including the IPv6 scope id: that is the Pi's current address.

**One Pi can answer from several addresses**, one per interface: its Wi-Fi IPv4 address, its
Wi-Fi `fe80::` address and, on machines running Docker, `fe80::` addresses on virtual bridges.
Group replies by device:

- by `id` when `"pairing":true`;
- by the `rtag` match otherwise.

Show each Pi once. To pick the address, prefer a `fe80::` reply that arrived on the interface
holding your default route, then IPv4. If the handshake to that address fails, try the next
address you received.

## 4. Pairing: 4-digit code plus a fingerprint confirmed on both sides

**UI flow on the PC:**

1. *Find devices* lists Pis that answered with `"pairing":true`.
2. Click **Pair**.
3. The Pi shows a 4-digit code. The user types it on the PC.
4. Both screens show a fingerprint. The user presses **Matches** on both.
5. Paired.

Pairing only works while the Pi's pairing window is open:

- **automatically** while no PC is paired yet (first-time setup needs nothing on the Pi beyond reading
  the code and pressing **Matches**);
- after that, for 2 minutes after someone runs `pilink pair` on the Pi (a *Pair new PC* menu item
  will come later).

The Pi handles one pairing at a time. 3 wrong codes lock pairing for 60 s.

Messages are plaintext JSON (type `0x01`). `pid` is 8 random bytes chosen by the PC, and it appears
in every pairing message.

| # | Direction | Message |
|---|---|---|
| P1 | PC→Pi | `{"t":"pair_hello","pid":..,"name":"MY-LAPTOP","commit": H("PILINK-COMMIT1" \|\| id_pub_pc \|\| eph_pub_pc \|\| rand_pc)}` |
| P2 | Pi→PC | `{"t":"pair_keys","pid":..,"name":"raspberrypi","id_pub":..,"eph_pub":..,"rand":..}` (the Pi now shows the code) |
| P3 | PC→Pi | `{"t":"pair_reveal","pid":..,"id_pub":..,"eph_pub":..,"rand":..}` (send immediately and resend until P3a arrives; the Pi checks it against the commit) |
| P3a | Pi→PC | `{"t":"pair_reveal_ok","pid":..}` |
| P4 | PC→Pi | `{"t":"pair_proof","pid":..,"mac": HMAC(k_confirm, "PC" \|\| T \|\| code)}` (after the user types the code) |
| P5 | Pi→PC | `{"t":"pair_proof_ok","pid":..,"mac": HMAC(k_confirm, "PI" \|\| T \|\| code)}`. The PC **must verify** this. |
| P6 | both | `{"t":"pair_confirm","pid":..,"mac": HMAC(k_confirm, "OK-PC" or "OK-PI" \|\| T)}`, sent when the user presses **Matches** |
| P7 | both | `{"t":"pair_confirm_ack","pid":..}` |
| – | either | `{"t":"pair_abort","pid":..,"reason":"cancel\|bad_code\|timeout\|bad_commit"}` |
| – | Pi→PC | `{"t":"pair_busy"}` (another pairing is already in progress) |
| – | Pi→PC | `{"t":"pair_abort","pid":..,"reason":"locked"}` in reply to P1 while pairing is locked after 3 wrong codes. Tell the user to wait a minute. |

**Field meanings:**

- `id_pub_*`: the Ed25519 identity public key, 32 bytes.
- `eph_pub_*`: a fresh X25519 key pair made for this pairing only, 32 bytes.
- `rand_*`: 16 random bytes.
- `code`: the 4 ASCII digits the user typed, for example `"0427"`.

**Derived values (computed by both sides):**

```
T      = H("PILINK-PAIR1" || id_pub_pc || eph_pub_pc || rand_pc || id_pub_pi || eph_pub_pi || rand_pi)
shared = X25519(own eph private, peer eph public)
okm    = HKDF-SHA256(ikm=shared, salt=T, info="PILINK pair keys", length=64)
k_confirm = okm[0:32]
dk        = okm[32:64]          (discovery key, stored with the pairing)
FP        = H("PILINK-FP1" || T)[0:8]
            shown as 16 uppercase hex digits in 4 groups: 7F3A-92C1-0B8E-D45F
```

**Rules:**

- **Commit first.** The PC must send the commit (P1) before it sees the Pi's keys, and must reveal
  exactly the committed values. This is what stops an attacker from grinding keys to fake a
  matching fingerprint.
- **Retransmission.** Resend P1, P3 and P4 every 1 s, up to 5 times, until the expected reply
  arrives. The Pi treats duplicate messages (same `pid`) idempotently.
- **Confirmation step (P6/P7).** The two users press **Matches** at different times, possibly a
  minute apart.
  - After the local user presses Matches, resend your P6 every 1 s until you receive P7, for up to
    120 s from P1.
  - Keep listening for the other side's P6 for the whole 120 s, and answer **every** P6 you receive
    with P7, including duplicates.
  - **Don't discard a peer's P6 that arrives before your own user has pressed Matches.** Verify it,
    remember it, and ack it. The Pi does all of this too.
- **Wrong code.**
  - If the Pi rejects P4, it sends `pair_abort` with reason `bad_code`.
  - If P5's MAC is wrong, the PC sends `pair_abort` (the Pi showing the code is not genuine).
  - In both cases, delete everything and tell the user to start again. The Pi shows a new code each
    time.
- **Saving.** Save the pairing **only when** the local user pressed **Matches** **and** the peer's
  valid `pair_confirm` has arrived. Cancel, a timeout of 120 s from P1, or any error means nothing
  is saved on either side.
- **Stored per Pi:** `id_pub_pi`, Pi device ID, name, `dk` and paired time. The ephemeral keys and
  `k_confirm` are thrown away.
- **Paired devices page:** list each paired Pi with its name, FP and paired date, plus a
  **Remove** button. Removing a Pi deletes its record immediately.
- **Unpaired on one side only.** The Pi silently ignores a PC it has forgotten, both its
  discovery tags and its handshakes. This happens after `pilink remove` or `pilink reset` on the
  Pi. When a paired Pi gives no answer to discovery or `hs_init` for 30 s, show it as *Offline*,
  with a **Pair again** button.
- **Pairing again** with a Pi you already know (same Pi device ID) replaces the old record. The Pi
  likewise replaces its record of your PC.

## 5. Secure session (every connection after pairing)

### 5.1 Handshake (always started by the PC)

```
HS1  PC→Pi  {"t":"hs_init","from":<PC id>,"to":<Pi id>,"eph":<X25519 pub>,"n":<16 random>,"sig":..}
            sig = Ed25519_sign(id_priv_pc, "PILINK-HS1-INIT" || pc_id || pi_id || eph_pc || n_pc)
HS2  Pi→PC  {"t":"hs_resp","from":<Pi id>,"eph":..,"n":..,"sid":<8 random>,"sig":..}
            sig = Ed25519_sign(id_priv_pi, "PILINK-HS1-RESP" || H(init_signed_bytes) || pi_id || eph_pi || n_pi || sid)
            where init_signed_bytes = the exact byte string the PC signed in HS1
```

- The Pi **silently drops** an `hs_init` from an unknown ID or with a bad signature.
- The PC **must verify** the `hs_resp` signature against the stored `id_pub_pi`.
- Session keys:
  ```
  okm = HKDF-SHA256(ikm=X25519(eph,eph), salt=n_pc || n_pi,
                    info="PILINK session v1" || pc_id || pi_id || sid, length=64)
  k_pc2pi = okm[0:32]
  k_pi2pc = okm[32:64]
  ```
- Send a ping (5.3) straight away. The Pi treats the session as live once that first packet passes
  authentication.

### 5.2 Encrypted packets (type `0x10`)

```
"PL1" | 0x10 | sid (8 bytes) | ctr (8 bytes, big-endian) | ciphertext+tag
AEAD  = ChaCha20-Poly1305, key = own direction key
nonce = 4 zero bytes || ctr (8 bytes)
AAD   = the first 20 bytes (the header)
```

- `ctr` starts at 0 for each direction and each session, and goes up by 1 for every packet. Never
  reuse a counter.
- On receive, drop packets that fail authentication. Use a replay window of 1024 packets.
- **Rekey** (a new handshake) every 120 s, or when `ctr` reaches 2^20. Keep the old session for
  10 s so packets in flight still decrypt.
- **Roaming:** each side sends to the source address of the **last authenticated packet** it
  received from the other. When an IP changes, the next valid packet updates it automatically.
- **Reconnect.** If no pong arrives for 6 s, run discovery again (with tags) and then a new
  handshake. Retry every 2 s with backoff up to 30 s. The tray shows *Reconnecting…*.

### 5.3 Inner messages (the first byte of the decrypted plaintext)

| Byte | Meaning |
|---|---|
| `0x01` | Control: UTF-8 JSON follows (5.4) |
| `0x02` | Ping, PC→Pi. Send every 2 s while idle. |
| `0x03` | Pong, Pi→PC |
| `0x20` | Input state, PC→Pi (section 6) |

### 5.4 Control messages (reliable)

Every control message carries an `"id"` (a number that goes up). The receiver answers
`{"t":"ack","id":N}`. Resend every 500 ms, up to 10 times, until the ack arrives. The receiver
handles a duplicate `id` only once.

| Message | Direction | Meaning |
|---|---|---|
| `{"t":"share_request"}` | Pi→PC | The Pi's user asked to share: today `pilink share` / `pilink toggle` on the Pi, later its taskbar button and GPIO button. Show *Allow?*, as the app does today. Offer "Always allow this Pi" as an option, stored per Pi; then answer `share_accept` without asking. |
| `{"t":"share_request"}` | PC→Pi | The **PC's** user starts sharing from the tray (*Share with <Pi name>*). A paired PC is trusted, so the Pi starts at once without asking and answers `share_state` `on`. If the Pi is already sharing with another PC, it answers `share_state` `off`. |
| `{"t":"share_accept"}` / `{"t":"share_decline"}` | PC→Pi | The user's answer |
| `{"t":"share_stop"}` | either | End sharing. Release everything. |
| `{"t":"share_state","on":true\|false}` | Pi→PC | The Pi's view of sharing, sent after the handshake and on every change |
| `{"t":"screen","w":3840,"h":2160}` | Pi→PC | Size in pixels of the Pi's desktop (all monitors). If not received, assume 1920×1080. |
| `{"t":"hello","name":..,"app":"PiRemote x.y","caps":["input-v1"],"boot":"<8 random bytes>"}` | both | Sent once after each handshake. Each side chooses `boot` once at program start and keeps it until it exits. **The Pi sends one too.** Message `id`s restart at 1 when the sender restarts, so when the peer's `boot` changes, clear your set of already-handled ids. The PC's `boot` also restarts key sequence numbers (section 6.2). |

The PC keeps the session up for as long as the app runs (pings every 2 s cost almost nothing). The
Pi can then reach the PC with `share_request` at any time.

## 6. Input sharing

### 6.1 Behaviour

- **Settings:** *Pi is on the* **Left / Right / Top / Bottom** of this screen; pointer speed (default
  1.0); a **release hotkey** (configurable). Ctrl+Alt+Del cannot be captured on Windows, so it is
  not forwarded.
- **Entering the Pi.** While sharing is on and the cursor pushes past that edge, input goes to the
  Pi. Hide or park the Windows cursor and swallow local input (low-level hooks returning non-zero).
  The Pi's cursor enters at the matching edge, with the position along the edge scaled
  proportionally.
- **Pointer position is kept on the PC side**, in normalised Pi coordinates `x, y` from 0 to 65535,
  covering the whole Pi desktop:
  - Move it by **raw mouse deltas** (Raw Input, so Windows acceleration is not applied) using
    `dx_norm = dx × speed × 65535 / pi_w`, and the same for y with `pi_h`.
  - Clamp the result to 0–65535.
- **Leaving the Pi.** Pushing past the opposite edge (for example x = 0 when the Pi is on the
  right), pressing the release hotkey, a `share_stop` or losing the session all do the same thing:
  send one final packet with no keys or buttons held, then give control back to Windows with the
  cursor at the matching edge.
- **Key repeat.** Send only real down/up transitions. **Filter out Windows auto-repeat downs.** The
  Linux side does its own key repeat.

### 6.2 Input state packet (inner type `0x20`, big-endian)

```
u8   0x20
u8   flags          bit0 = pointer is on the Pi (active)
u16  x              0..65535
u16  y              0..65535
i32  wheel_v_total  running total of vertical wheel, in 1/120 notch units (wraps around)
i32  wheel_h_total  running total of horizontal wheel, in 1/120 notch units
u8   buttons        bit0 left, bit1 right, bit2 middle, bit3 back (X1), bit4 forward (X2)
u8   n_events       0..8
     n_events × { u32 seq, u16 evdev_code, u8 value (1 = down, 0 = up) }
u8   n_down         0..16
     n_down × u16 evdev_code     keys currently held down
```

- `seq` starts at 1 when the PC app starts and goes up by 1 for each key event. **It does not reset
  on rekeys or reconnects.** It restarts only with a new app instance, which has a new `boot` in
  `hello`. Each packet repeats the **last 8 key events**, so a lost packet doesn't lose a
  keystroke. The Linux side applies events with
  `seq > last applied`, then corrects against the `n_down` list.
- What the Linux side treats as already applied:
  - events in inactive packets (they were typed on the PC);
  - the history in the first packet of a share when it knows no earlier `seq` for this `boot`
    (after its own restart, for example), so keystrokes from an earlier share are never typed
    again. Keys still held come through `n_down`.
  - It remembers the last applied `seq` per PC and `boot` between shares. After a `boot` change
    it applies the new instance's events from the start.
- The wheel totals are compared only between consecutive active packets: scrolling done while
  the pointer is on the PC is not replayed.
- **When to send:**
  - on every change (mouse moves are capped at 250 packets per second; merge moves in between);
  - while active and nothing is changing: every 250 ms.
- If the Pi hears nothing for 3 s, it releases every key and button.

### 6.3 Key codes: send Linux evdev codes

Convert from the low-level hook's scan code:

- **Non-extended** scan codes 0x01–0x58: **evdev code = scan code**. Exceptions:
  - Pause (`E1 1D 45`) → 119.
  - F13–F23 are scan codes 0x64–0x6E → 183–193. F24 is 0x76 → 194.
- **Extended (E0) keys:**

| E0 scan code | evdev | Key | E0 scan code | evdev | Key |
|---|---|---|---|---|---|
| 1C | 96 | KP Enter | 4F | 107 | End |
| 1D | 97 | Right Ctrl | 50 | 108 | Down |
| 35 | 98 | KP / | 51 | 109 | Page Down |
| 37 | 99 | Print Screen | 52 | 110 | Insert |
| 38 | 100 | Right Alt (AltGr) | 53 | 111 | Delete |
| 47 | 102 | Home | 5B | 125 | Left Win |
| 48 | 103 | Up | 5C | 126 | Right Win |
| 49 | 104 | Page Up | 5D | 127 | Menu |
| 4B | 105 | Left | 20 | 113 | Mute |
| 4D | 106 | Right | 2E / 30 | 114 / 115 | Volume down / up |
| 22 | 164 | Play/Pause | 24 | 166 | Stop |
| 10 | 165 | Previous track | 19 | 163 | Next track |

- Drop unknown keys and do not send them.
- Ignore the fake shift / Ctrl events Windows injects around AltGr and extended keys (for example
  the `LLKHF_INJECTED` flag, and the fake `0x2A` / `0x1D` scan codes).

## 7. Clipboard, files and gestures

### 7.1 Stream channel (TCP, same port 4260)

Data too big for one datagram uses an encrypted **TCP connection to the Pi's port 4260**. The PC
always opens it, so it still needs no inbound firewall rule. Use **one request per connection**,
and close the connection when it's done.

- **Framing:** every frame is a `u32` big-endian length followed by that many bytes.
- **Handshake:** the same as 5.1, but with its own labels and key info. Frames 1 and 2 are
  plaintext `"PL1" 0x01 JSON`:
  ```
  ST1  PC→Pi  {"t":"st_init","from":<PC id>,"to":<Pi id>,"eph":..,"n":<16>,"sig":..}
              sig = Ed25519_sign(id_priv_pc, "PILINK-ST1-INIT" || pc_id || pi_id || eph_pc || n_pc)
  ST2  Pi→PC  {"t":"st_resp","from":<Pi id>,"eph":..,"n":..,"sid":<8>,"sig":..}
              sig = Ed25519_sign(id_priv_pi, "PILINK-ST1-RESP" || H(init_signed_bytes) || pi_id || eph_pi || n_pi || sid)
  okm = HKDF-SHA256(ikm=X25519(eph,eph), salt=n_pc || n_pi,
                    info="PILINK stream v1" || pc_id || pi_id || sid, length=64)
  k_pc2pi = okm[0:32]
  k_pi2pc = okm[32:64]
  ```
  Verify ST2's signature. An unpaired PC or a bad signature gets the connection closed with no
  reply.
- **Encrypted frames, after the handshake:**
  - ChaCha20-Poly1305 with the direction key.
  - nonce = 4 zero bytes || `u64` counter. The counter starts at 0 for each direction and goes up
    by 1 per frame.
  - No AAD.
  - Plaintext = 1 kind byte + payload. Kinds: `0x01` JSON, `0x02` data (up to 64 KiB), `0x03` end
    of data.
- **Limits:** the Pi gives up after 10 s in the handshake and 30 s between frames, and accepts at
  most 4 streams at once.
- **Requests**, each a JSON frame from the PC:

| Request | Pi answers |
|---|---|
| `{"op":"clip_pull","cid":"<cid>"}` | `{"ok":true,"len":N}`, then data frames and end. Or `{"ok":false,"error":"gone"}` (a newer copy replaced it, or sharing is off): ignore it. |
| `{"op":"clip_push","len":N}` | `{"ok":true}`. Then the PC sends data frames and end, and the Pi answers `{"ok":true}`. Only while sharing with this PC; at most 1 MiB of UTF-8. |
| `{"op":"file_pull","fid":"<fid>"}` | `{"ok":true,"name":..,"size":N}`, then data frames and end. Or `{"ok":false,"error":"gone"}`. |
| `{"op":"file_push","name":"..","size":N}` | `{"ok":true}` or `{"ok":false,"error":"not enough space"\|"bad size"}`. Then the PC sends exactly `size` bytes as data frames and end, and the Pi answers `{"ok":true,"saved_as":"name.ext"}`. |

### 7.2 Clipboard (text only, only while sharing with this PC)

- **Pi → PC:** control `{"t":"clip","cid":..,"text":".."}` when the text is at most 700 bytes of
  UTF-8. Otherwise `{"t":"clip","cid":..,"len":N}`, and the PC fetches it with `clip_pull`. Put the
  text on the Windows clipboard.
- **PC → Pi:** watch the Windows clipboard (`AddClipboardFormatListener`, `CF_UNICODETEXT`).
  - At most 700 bytes: send control `{"t":"clip","cid":"pc:<n>","text":".."}`.
  - Larger, up to 1 MiB: use the `clip_push` stream.
  - Bigger copies stay local.
- **Never echo back** text you just received from the Pi. The Pi doesn't echo either.
- Sync only copies made **after** sharing starts. Stop syncing as soon as sharing stops.

### 7.3 Files

- **Pi → PC ("Send to PC" on the Pi):**
  1. The Pi sends control `{"t":"file_offer","fid":"<32 hex>","name":..,"size":N}`. It repeats the
     offer every 30 s and after each reconnect until it gets a result, so remove duplicates by
     `fid`.
  2. Ask the user: *Save <name> (<size>) from <Pi name>?*
  3. On yes: send control `{"t":"file_result","fid":..,"status":"accepted"}`, then use
     `file_pull`.
  4. Save into Downloads with a unique name.
  5. Send `{"t":"file_result","fid":..,"status":"done","saved_as":".."}`.

  Other outcomes:
  - Declined: `"status":"declined"`.
  - Error: `"status":"failed","detail":".."`.
  - Pi→PC `{"t":"file_cancel","fid":..}` means another PC took the file: drop the prompt.
- **PC → Pi:** add a tray item *Send files to <Pi name>…* and, if you can, an Explorer *Send to*
  entry. For each file, open one `file_push` stream.
  - The Pi saves to `~/Downloads/PiLink` and shows a notification. It cleans the name and makes it
    unique.
  - Sharing doesn't need to be on, but the PC does need a live session.
- Offers and results are ordinary control messages: their own `"id"`, an ack, and retransmission
  (5.4). The file's identifier is `fid`, never `id`.

### 7.4 Gestures and touchpad scrolling

- **Two-finger scrolling:** add it to the input packet's wheel totals (6.2) in 1/120-notch units.
  The old Pi-side settings now live on the PC:
  - 14 units per mm of finger travel;
  - natural direction on by default (fingers up = content up = wheel negative).
- **Gestures:** control `{"t":"gesture","g":"<name>"}`.
  - Names: `swipe3_up`, `swipe3_down`, `swipe3_left`, `swipe3_right`, `swipe4_up`, `swipe4_down`,
    `swipe4_left`, `swipe4_right`, `tap3`, `pinch_in`, `pinch_out`, `monitor_pi`, `monitor_other`,
    `monitor_toggle`. A name is 1–24 characters of `[a-z0-9_]`.
  - The Pi decides what each name does, from its own settings file. It ignores unknown names, and
    most gestures while sharing is off. `monitor_*` (switching the LG monitor's input) works at any
    time.
- **Win+Alt+M on the laptop** sends `monitor_toggle`, as before.

### 7.5 Per-PC permissions (receiver policy)

The receiver may restrict each paired PC (PiLink Settings, `settings.json`): `input`,
`clipboard`, `files_in` (PC to receiver), `files_out` (receiver to PC), `gestures`, `commands`
(gestures whose action runs a program). Everything is allowed by default. Effects on the wire:

- `input` off: sharing is refused with `share_stop`; if switched off while sharing, the receiver
  stops sharing on the next input packet.
- `clipboard` / `files_in` / `files_out` off: the stream reply is `{"ok": false, "error":
  "not allowed"}`; `clip` and `file_offer` control messages are not sent to that PC and its `clip`
  messages are ignored.
- `gestures` / `commands` off: the gesture is ignored.

## 8. Timers at a glance

| Item | Value |
|---|---|
| Discovery resend / window | 1 s / 5 s |
| Pairing window on the Pi / pairing timeout | 2 min / 120 s from P1 |
| Wrong codes before lock / lock time | 3 / 60 s |
| Pairing retransmit | P1/P3/P4: every 1 s, up to 5 times. P6: every 1 s until acked, up to 120 s from P1 |
| Ping while idle / reconnect after silence | 2 s / 6 s |
| Rekey | 120 s or 2^20 packets, keeping the old session for 10 s |
| Control retransmit | every 500 ms, up to 10 times |
| Input keepalive while active / Pi releases everything after | 250 ms / 3 s |
| Mouse packet rate cap | 250 per second |
| Stream: handshake / idle timeout / max parallel | 10 s / 30 s / 4 |
| File offer repeat (Pi) | every 30 s and after each reconnect, until a result |
| Clipboard inline limit / maximum | 700 bytes / 1 MiB of UTF-8 |
