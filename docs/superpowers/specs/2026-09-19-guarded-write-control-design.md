# Guarded write/control support for nautel-webaui — design

Status: **design, approved in brainstorming; not yet implemented.**
Owner/reviewer: Steve (ae6ch). Author: design session (Claude).
Date: 2026-09-19.

> Scope guard for the whole document: **nothing here may send a command to a
> live, on-air transmitter.** Every write path built from this design is
> validated dry-run first, then against a **spare unit only**. The project is
> read-only today by choice; this adds a deliberately small, gated write
> surface.

## 1. Problem and context

The Nautel AUI write encoding is fully decoded and documented in
[`docs/PROTOCOL.md`](../../PROTOCOL.md) ("Write commands"). Wire mechanics are
already done in code: `encode(msg_type, payload)` builds framed, FD-escaped
frames, so a `SetRequest` is `encode(0x02, channelID + valuelen + value)` and a
reboot is `encode(0x12, b"\x02")`. The remaining problem is **not**
reverse-engineering — it is safety and UX.

The decisive safety fact: **the login handshake does not gate writes.** A wrong
or empty password still returns a `00 00 00 00` ack, and whether the
transmitter applies a write from an unauthenticated session is untested (assume
yes). Therefore **the client is the only safety layer we control**, and this
design is that layer.

### 1.1 What the code gives us today

- `encode()` / `FrameReader` — framing + FD-escape, both directions. Done.
- `Spec` — every channel's numeric ID, `scale`, signedness, units, from
  `tx_spec.xml` / `.tx_spec.cache.xml`. Keyed by numeric wire ID (the identity;
  fIDs can alias — see PROTOCOL.md §Channel model).
- `LiveSource(DataSink)` — **uniquely owns the TCP socket** (`self.writer`) to
  the transmitter. Has `subscribe()` (writes SUBSCRIBE/READ); has no `set()`.
- `DemoSource` / `ReplaySource` — **have no socket writer at all.** A write path
  that lives only where a socket lives is therefore *structurally* absent from
  these two by construction, not by a flag (satisfies constraint #7).
- `Server` — dependency-free HTTP + WebSocket, binds `127.0.0.1` only. Its WS
  loop already dispatches inbound `{"op":"subscribe"}` → `source.subscribe()`.
  That dispatch point is where the gate attaches.

## 2. Evidence: how a transmitter responds to a write

Gathered from the owner's private captures (`nautel-settings.pcapng`,
`reboot-nautel-aui.pcapng`) — external, gitignored, real IPs/live data, **not
committed and not reproduced here**. Only derived structure is recorded.

### 2.1 SET acknowledgement — server frame type `0x0C` (newly decoded)

`PROTOCOL.md` currently documents server types `0x0B/0x0D/0x0F/0x14` only. The
settings capture shows a **dedicated SET-acknowledgement frame, type `0x0C`**:

- **Exactly 1:1** with writes — 26 SETs → 26 `0x0C` frames, per-channel counts
  matching, **including the 266-byte and 437-byte preset-blob writes** (so the
  ack is not scalar-only).
- Payload is **4 bytes = the written channel ID, little-endian** (write
  `0x040b0026` → ack `26 00 0b 04`). Zero non-4-byte payloads, zero acks without
  a matching preceding SET, in this capture.
- The ack lands within the same burst (a few interleaved telemetry frames
  later), and **fresh DATA for the written channel follows it** — the read-back.

So there are **two distinct positive signals**, and the design keeps them
separate:

| Signal | Meaning | Source |
|---|---|---|
| `0x0C` echo of channel ID | the transmitter **received** the SET | one `0x0C` frame |
| subsequent DATA for that channel | the value **actually applied** | normal telemetry read-back |

### 2.2 Reboot has no protocol confirmation

In `reboot-nautel-aui.pcapng`, the `0x12/0x02` "Reboot AUI":
- produces **no `0x0C`, no distinct reply** — telemetry DATA simply continues;
- the TCP socket **does not drop** within the capture window.

So **reboot success is out-of-band only** (operator observes the unit). The UI
must present reboot as "sent — no confirmation available," never a green check.

### 2.3 Caveats carried into the design (do not over-claim)

1. **Every write in these captures succeeded.** There is *no* example of a
   rejected/failed write. `0x0C` is confirmed only as a **positive receipt**;
   the negative/error shape is unknown. Design rule: **absence of `0x0C` within
   a timeout = UNCONFIRMED, never "rejected."**
2. `0x0C` = received ≠ applied. Never conflate; confirm "applied" via read-back.
3. One unit, one firmware (VS / `NAPE83`). Only vlen=4 scalars and the two blob
   widths were seen — still no 1- or 2-byte scalar example.
4. `0x0C` is 1:1 with writes *in this capture*; we cannot prove it never fires
   in another context. Match by (channel id, recency) rather than assuming the
   next `0x0C` is ours.

## 3. Non-negotiable safety constraints (restated; the design satisfies each)

1. **Off by default** — writes disabled unless `--enable-control`; never with
   `--demo`/`--replay`.
2. **Channel allowlist**, not "write anything" — small, reviewed; no generic
   arbitrary-channel surface in v1.
3. **Per-action confirmation** carrying the exact channel + value.
4. **Spare-unit validation only** — never on-air.
5. **Dry-run mode** that logs the exact frame it *would* send without sending —
   the default state when control is first enabled.
6. **Audit log** of every write attempt.
7. **Structurally impossible** from `DemoSource`/`ReplaySource`, not just
   disabled.

## 4. Decisions locked in brainstorming

| Decision | Choice |
|---|---|
| v1 write surface | Reboot-AUI action **plus** the full gated **scalar SET path**; scalar allowlist **ships empty** (or one benign, read-back-able channel Steve names). |
| Confirm UX | **Risk-tiered**: typed-token confirm for reboot (and any future RF/power); **arm→fire** for benign scalars. |
| Auth as defense-in-depth | **Not coupled** to control. Login proves nothing here; the client-side gate is the whole safety story, and the UI says so honestly. |
| Where the capability lives | **(A)** a dedicated `Control` object, constructed only for `LiveSource` + `--enable-control`. |
| Interaction model | **Two-phase, server-computed prepare → commit.** The browser never encodes the frame. |
| Value-width policy | **Explicit per-allowlist-entry `valuelen`, required, no default.** Sourced from a real AUI capture for that channel. Assuming 4 is forbidden. |
| Gate location | **Server-side** (Python). The browser is untrusted; every check re-runs on commit. |

## 5. Architecture

```
browser (aui.html)                Server (Python)                 transmitter
──────────────────                ───────────────                 ───────────
 arm/fire or typed-token   ──ws──►  _websocket() dispatch
 gesture on a control                 │
                                      ▼
                               Control (only exists when
                               live + --enable-control)
                                 • allowlist (risk class,
                                   valuelen, encoder)
                                 • dry_run state
                                 • pending prepared requests
                                 • audit log (JSONL)
                                      │  commit, not dry-run
                                      ▼
                               LiveSource.send_frame(bytes) ──tcp──► SET/MAINT
                                      ▲                                  │
                               match 0x0C ack + read-back ◄──tcp────────┘
```

- `DemoSource` / `ReplaySource`: `Server.control is None`. There is **no object
  to call** and no socket to call it on. Constraint #7 holds by construction.

### 5.1 Components (single responsibility each)

**`Control`** — the gate. Constructed only in `main()` when the source is a
`LiveSource` and `--enable-control` is set. Depends on: the `Spec` (for decode),
the allowlist, and a `send` callable bound to the live source. Does **not**
import the socket. Responsibilities:
- Hold the **allowlist** (see §6) and reject anything not in it.
- Hold `dry_run` (bool, defaults **True**).
- `prepare(op, channel_key|action, raw_value)` → validates, encodes the exact
  frame, returns a `PreparedRequest` (request_id, channel/action, decoded human
  value, `frame_hex`, `risk_class`, `dry_run`, expiry). Stores it pending.
- `commit(request_id, token)` → re-validates allowlist + token + expiry, then:
  - dry-run → **log only**, return `{committed:false, dry_run:true, frame_hex}`;
  - live → call `send`, arm an **ack/read-back watcher**, return
    `{committed:true, awaiting_confirmation:true}`.
- `audit(event)` → append one JSONL record for every prepare, commit, dry-run,
  send, ack, timeout (§8).
- Own the **confirmation watcher** state: when a SET is sent, remember
  `(channel_id, sent_at, request_id)`; the `LiveSource` receive loop calls
  `Control.note_ack(channel_id)` on each `0x0C` and `Control.note_value(channel_id, value)`
  on read-back, resolving the pending confirmation or timing out.

**`LiveSource`** — gains exactly two small, mechanical additions:
- `send_frame(frame: bytes)` — `self.writer.write(frame); await drain()`. Raw
  send of an already-encoded frame. It does **not** know about allowlists; the
  `Control` object is the only caller and has already validated.
- In `_handle_session`, route the **new `0x0C`** frame (and the already-parsed
  DATA values) to `Control` callbacks when a `Control` is attached. `0x0C`
  handling is added to `FrameReader` consumers, and PROTOCOL.md updated.

**`Server`** — gains `self.control` (default `None`) and, in `_websocket()`,
dispatch for `{"op":"prepare"}` / `{"op":"commit"}` / `{"op":"control_status"}`.
If `self.control is None`, these ops return `{"error":"control_disabled"}`. The
server pushes confirmation/timeout results back over the same WS.

**`aui.html`** — the footer RF On/RF Off/Reset buttons stay **disabled** in v1
(RF is not in scope). A **Control panel** area is added, visible only when
`control_status` reports enabled, showing the dry-run banner, the reboot button
(typed-token), and — when the allowlist is non-empty — the scalar controls
(arm→fire). Every gesture shows the **server-computed** channel + decoded value
+ frame hex before commit.

## 6. Allowlist schema

A static, in-repo Python structure (reviewed in code review, not user-editable
at runtime). One entry per permitted action:

```python
# risk_class: "high"  -> typed-token confirm (type the literal token)
#             "benign"-> arm->fire
ALLOWLIST = {
    # actions (MAINTENANCE)
    "reboot_aui": {
        "kind": "action", "msg_type": 0x12, "action_byte": 0x02,
        "risk_class": "high", "confirm_token": "REBOOT",
        "label": "Reboot AUI",
        "confirmable": False,   # no 0x0C / no read-back exists (see §2.2)
    },
    # scalars (SET) — SHIPS EMPTY in v1. Example of the required shape:
    # "example_channel": {
    #     "kind": "scalar", "channel_key": "TX_...", "valuelen": 4,
    #     "risk_class": "benign",
    #     "min": <disp>, "max": <disp>,   # required display-unit bounds
    #     "readback_key": "TX_...",       # channel to watch for "applied"
    #     "confirmable": True,
    # },
}
```

Rules enforced by `Control`:
- Reject any op whose key is not in `ALLOWLIST`.
- `valuelen` is **required** and taken from this table (from a real capture of
  that channel), never defaulted to 4.
- Scalar value must parse and fall within `[min, max]` in display units; encode
  as `round(displayed / scale)`, signed per `Spec`, packed to exactly
  `valuelen` bytes; **range-check the packed integer fits the width** (reject on
  overflow rather than silently truncating).
- `risk_class` selects the confirm gesture and the required token.
- `confirmable=False` (reboot) → the commit result explicitly says "no
  confirmation available; observe the unit."

Shipping the scalar list empty means v1 exercises the entire scalar
encode/prepare/commit/dry-run/audit machinery (via tests and, on the spare unit,
a temporarily-added benign entry) while exposing only the reboot in the shipped
allowlist.

## 7. WebSocket message schema

Client → server:
```jsonc
{"op":"control_status"}
{"op":"prepare", "action":"reboot_aui"}
{"op":"prepare", "target":"example_channel", "value":12.5}
{"op":"commit",  "request_id":"<id>", "token":"REBOOT"}   // token: typed-token, or the
                                                          // request_id echoed for arm->fire
```
Server → client:
```jsonc
{"op":"control_status", "enabled":true, "dry_run":true,
 "actions":[{"key":"reboot_aui","label":"Reboot AUI","risk":"high"}],
 "scalars":[/* possibly empty */], "authenticated":false,
 "note":"login does not gate writes; this client is the only safety layer"}

{"op":"prepared", "request_id":"<id>", "kind":"action|scalar",
 "label":"Reboot AUI", "decoded":"reboot AUI",
 "frame_hex":"ff 02 00 00 00 12 02 fe", "risk":"high",
 "dry_run":true, "expires_in":30, "confirmable":false}

{"op":"commit_result", "request_id":"<id>", "dry_run":true,
 "committed":false, "frame_hex":"...", "awaiting_confirmation":false}

{"op":"confirmation", "request_id":"<id>", "state":"received|applied|timeout",
 "detail":"0x0C ack for 0x... / read-back value X / no ack in Ns"}
```

Prepared requests **expire** (e.g. 30 s) and are single-use; a commit for an
unknown/expired/mismatched-token id is rejected and audited.

## 8. Dry-run and audit

- **Dry-run** is the state, defaulting **on** whenever control is enabled.
  Toggling it off is itself an explicit, audited operation and is called out in
  the UI banner. In dry-run, `commit` runs the full validation and **logs the
  exact frame** it would send, then returns without touching the socket.
- **Audit log** — append-only JSONL, one record per event
  (`prepare`, `commit`, `dry_run_commit`, `send`, `ack`, `applied`, `timeout`,
  `reject`), each with UTC timestamp, request_id, op, channel/action, decoded
  value, `frame_hex`, dry_run flag, and outcome. Path via `--audit-log`
  (default alongside the spec cache); also echoed to stderr. The audit write
  happens **before** the socket send for `send` events, so a crash mid-send
  still leaves a record of intent.

## 9. CLI / wiring changes (`main()`)

- Add `--enable-control` (bool). Add `--audit-log PATH`. Add
  `--allow-live-write` **not** added — dry-run default is the guard; going live
  is a UI toggle, audited.
- `ap.error(...)` if `--enable-control` is combined with `--demo`/`--replay`.
- Construct `Control` **only** in the live branch when `--enable-control` is set;
  otherwise `server.control` stays `None`.
- Print a bold stderr banner when control is enabled: enabled, dry-run state,
  allowlist contents, and the "login does not gate writes" caveat.

## 10. Testing strategy (no hardware; TDD)

The whole point of the empty-allowlist scalar path is that it is testable with
**zero transmitter**:
1. **Encoder golden tests** — `Control.prepare` for a synthetic benign scalar
   reproduces the exact bytes for the captured writes (e.g.
   `TX_HD_VOLTS_INCREASE_VOLTS_LIMIT` = −1000 → `18 fc ff ff`), and the reboot
   frame equals `ff 02 00 00 00 12 02 fe`. Golden values come from the capture.
2. **Width/overflow tests** — a value that doesn't fit `valuelen` is rejected;
   signed negatives pack correctly; a non-4 width packs to that width.
3. **Gate tests** — non-allowlisted key rejected; out-of-range value rejected;
   expired/reused/mismatched-token commit rejected; each rejection audited.
4. **Dry-run test** — commit in dry-run never calls `send`; the frame is logged;
   audit shows `dry_run_commit`.
5. **Structural-impossibility test** — with `--demo`/`--replay`, `server.control
   is None` and `prepare`/`commit` ops return `control_disabled`; `DemoSource`
   and `ReplaySource` have no `send_frame`.
6. **Confirmation-watcher tests** — feed a synthetic `0x0C` for the sent channel
   → `received`; feed read-back DATA → `applied`; feed nothing → `timeout`
   marked UNCONFIRMED (never "rejected"). Feed a `0x0C` for a *different*
   channel → not matched.
7. **Reboot confirmability test** — reboot commit result carries
   `confirmable:false` and never claims success.

Only after all of the above pass, and **only on the spare unit**, run one
dry-run → real-write → read-back cycle on a single benign, temporarily-added
allowlist entry — never RF, power, or an on-air unit.

## 11. Explicitly out of scope for v1

- RF on/off (`TX_RF_ON_OFF`), power set-point — **never captured**; do not
  guess. Capture on the spare unit and understand before adding.
- Preset selection — the captured `OAP_ACTIVE_PRESET` / `TX_CURRENT_PRESET_STATE`
  writes are opaque 266/437-byte blobs; "load preset by index" was not observed.
  Blob format is a separate reverse-engineering effort.
- Reboot sibling actions (`REBOOT_ACTIVE_EXCITER` / `REBOOT_STANDBY_EXCITER`) —
  action codes unconfirmed.
- Any negative/error-response handling beyond "timeout = unconfirmed," until a
  rejected write is actually captured.

## 12. Implementation order (for the later plan)

1. Document `0x0C` in PROTOCOL.md (server-frame table + a "Write acknowledgement"
   note with the caveats from §2.3).
2. `Control` object + allowlist + encoder + audit, fully unit-tested (§10.1–5).
3. `LiveSource.send_frame` + `0x0C`/read-back routing + watcher (§10.6).
4. `Server` ops + `control_status`; `main()` wiring + banner (§9).
5. `aui.html` control panel: dry-run banner, reboot (typed-token), scalar
   arm→fire shown only when the allowlist is non-empty.
6. Spare-unit validation cycle (§10, final paragraph) — gated on Steve.
```
