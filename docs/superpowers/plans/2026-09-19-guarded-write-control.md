# Guarded Write/Control Support Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a small, gated, off-by-default write surface (reboot + a scalar SET path with an empty allowlist) to the read-only nautel-webaui, with server-side validation, dry-run default, per-write confirmation from real ack evidence, and full audit.

**Architecture:** A dedicated `Control` object (in a new `nautel_control.py`) holds the allowlist, dry-run state, the frame encoders, the audit log, and the confirmation watcher. It is constructed **only** for a `LiveSource` when `--enable-control` is set, so demo/replay writes are impossible by construction (no object, no socket). The browser never encodes frames: it sends `prepare`/`commit` over the existing WebSocket, the server computes the exact frame, the human confirms it (typed-token for reboot, arm→fire for scalars), and `Control` sends it (or, in dry-run, only logs it) and watches for the `0x0C` receipt ack plus a value read-back.

**Tech Stack:** Python 3 standard library only (asyncio, struct, json, time, uuid); no third-party runtime or test dependencies. Tests use stdlib `unittest`. Front end is plain JS in `aui.html`.

**Spec:** [`docs/superpowers/specs/2026-09-19-guarded-write-control-design.md`](../specs/2026-09-19-guarded-write-control-design.md) — read it alongside this plan; the plan implements that spec and its evidence/caveats.

## Global Constraints

Every task's requirements implicitly include these (verbatim from the spec):

- **Dependency-free:** Python 3 stdlib only in `nautel_bridge.py`, `nautel_control.py`, and `aui.html`. No third-party imports. Tests use `unittest`.
- **Never send to a live/on-air transmitter.** All development is dry-run and hardware-free; any real write is spare-unit only and gated on the owner. No task in this plan connects to hardware.
- **Off by default:** writes require `--enable-control`; the flag is refused together with `--demo`/`--replay`.
- **Allowlist only:** no generic arbitrary-channel write. Each allowlist entry's `valuelen` is **required and explicit; never defaulted to 4.**
- **Dry-run defaults ON** whenever control is enabled. Leaving dry-run is an explicit, audited action.
- **Audit every attempt** (prepare, commit, dry_run_commit, send, ack, applied, timeout, reject, set_dry_run) as append-only JSONL.
- **Structurally impossible** from `DemoSource`/`ReplaySource`: `Server.control is None`, and neither class has a `send_frame`.
- **Browser never encodes frames.** The server computes every frame; every allowlist/token/expiry check re-runs on `commit`.
- **Confirmation semantics:** `0x0C` = *received*; subsequent DATA read-back = *applied*; **absence within timeout = UNCONFIRMED, never "rejected"**; reboot is `confirmable=False` and never shows success.
- **Value encoding:** scalar wire value = `round(displayed / scale)`, signed per the channel's `Spec` entry, packed to exactly `valuelen` bytes; overflow is rejected, never truncated.

All commands below are run from the repo root: `/Users/ser/code/nautel/.claude/worktrees/nervous-bohr-7f663b`.

---

### Task 1: Document the `0x0C` SET-ack in PROTOCOL.md

**Files:**
- Modify: `docs/PROTOCOL.md` (server→client message table ~line 61-66; Write commands section ~line 127-182)

**Interfaces:**
- Consumes: nothing.
- Produces: the documented meaning of `0x0C` that Tasks 4–5 implement against.

This is a documentation-accuracy task (no code, no test). It records the reverse-engineering finding so later tasks and future readers agree on it.

- [ ] **Step 1: Add `0x0C` to the server→client table**

In the "Server → client" table in `docs/PROTOCOL.md`, add a row (keep the existing rows):

```markdown
| `0x0C` | SETACK | one 4-byte frame per accepted SET, payload = the written channelID (u32le) — see [Write commands](#write-commands) |
```

- [ ] **Step 2: Add a "Write acknowledgement" subsection under Write commands**

After the MAINTENANCE subsection and before "### Safety", insert:

```markdown
### Write acknowledgement (`0x0C`)

A SET is acknowledged by a dedicated server frame, type `0x0C`, whose 4-byte
payload is the written channel ID little-endian (a write to `0x040b0026` is
acked by `26 00 0b 04`). In the settings capture this was exactly 1:1 — 26 SETs,
26 acks, per-channel counts matching, including the 266/437-byte preset blobs.
Fresh DATA for the written channel follows the ack, so there are two distinct
signals: the `0x0C` ack means *received*, and the subsequent DATA value means
*applied*.

Caveats, because every write in the capture succeeded:

- There is **no example of a rejected write**, so `0x0C` is confirmed only as a
  positive receipt. Absence of a `0x0C` within a timeout must be treated as
  **unconfirmed, not rejected** — the error/negative shape is unknown.
- `0x0C` = received ≠ applied; confirm "applied" via the read-back value.
- MAINTENANCE/reboot produces **no `0x0C` and no distinct reply** (telemetry just
  continues, and the socket did not drop within the capture), so a reboot has
  **no protocol-level confirmation**.
- One unit / one firmware; only 4-byte scalar values and the two blob widths
  were observed.
```

- [ ] **Step 3: Commit**

```bash
git add docs/PROTOCOL.md
git commit -m "docs: document the 0x0C SET-ack frame and its caveats"
```

---

### Task 2: Frame encoders + allowlist scaffold (`nautel_control.py`)

**Files:**
- Create: `nautel_control.py`
- Create: `tests/__init__.py` (empty)
- Test: `tests/test_encoders.py`
- Modify: `nautel_bridge.py:46-47` (add message-type constants)

**Interfaces:**
- Consumes: `encode`, `MSG_SET`, `MSG_MAINT` from `nautel_bridge`.
- Produces:
  - `encode_scalar_value(display: float, scale: float, signed: bool, valuelen: int) -> bytes`
  - `build_set_frame(channel_id: int, value_bytes: bytes) -> bytes`
  - `build_action_frame(msg_type: int, action_byte: int) -> bytes`
  - `RISK_HIGH = "high"`, `RISK_BENIGN = "benign"`
  - `ALLOWLIST: dict[str, dict]` (reboot entry present; scalar list empty with a commented example)

- [ ] **Step 1: Add message-type constants to `nautel_bridge.py`**

After line 47 (`MSG_DATA, MSG_SUBSCRIPTION, ... = 0x0B, 0x0D, 0x0F, 0x14`), add:

```python
MSG_SET, MSG_SETACK, MSG_MAINT = 0x02, 0x0C, 0x12
```

- [ ] **Step 2: Write the failing encoder tests**

Create `tests/__init__.py` (empty), then `tests/test_encoders.py`:

```python
import unittest
from nautel_bridge import FrameReader, MSG_SET, MSG_MAINT
from nautel_control import (encode_scalar_value, build_set_frame,
                            build_action_frame, ALLOWLIST, RISK_HIGH)


class TestScalarValue(unittest.TestCase):
    def test_signed_negative_matches_capture(self):
        # TX_HD_VOLTS_INCREASE_VOLTS_LIMIT wrote -1000 as 18 fc ff ff
        self.assertEqual(encode_scalar_value(-1000, 1, True, 4),
                         bytes.fromhex("18fcffff"))

    def test_scaled_value(self):
        # display 15.0 A at scale 0.001 -> wire 15000
        self.assertEqual(encode_scalar_value(15.0, 0.001, True, 4),
                         (15000).to_bytes(4, "little", signed=True))

    def test_boolean_as_four_bytes(self):
        self.assertEqual(encode_scalar_value(1, 1, True, 4),
                         bytes.fromhex("01000000"))

    def test_overflow_rejected_not_truncated(self):
        with self.assertRaises(ValueError):
            encode_scalar_value(70000, 1, True, 2)  # >32767, will not fit i16

    def test_narrow_width_ok(self):
        self.assertEqual(encode_scalar_value(5, 1, False, 1), b"\x05")


class TestFrames(unittest.TestCase):
    def test_reboot_frame_matches_capture(self):
        # Reboot AUI = ff 02 00 00 00 12 02 fe
        self.assertEqual(build_action_frame(MSG_MAINT, 0x02),
                         bytes.fromhex("ff02000000120 2fe".replace(" ", "")))

    def test_set_frame_roundtrips_through_framereader(self):
        # Round-trip proves framing + FD-escaping without hand-computing escapes.
        frame = build_set_frame(0x01000713, bytes.fromhex("18fcffff"))
        (msg_type, payload), = FrameReader().feed(frame)
        self.assertEqual(msg_type, MSG_SET)
        # payload = channelID(4 le) + valuelen(2 le) + value
        self.assertEqual(payload,
                         bytes.fromhex("13070001") + b"\x04\x00" + bytes.fromhex("18fcffff"))


class TestAllowlist(unittest.TestCase):
    def test_reboot_present_and_high_risk_unconfirmable(self):
        entry = ALLOWLIST["reboot_aui"]
        self.assertEqual(entry["kind"], "action")
        self.assertEqual(entry["risk_class"], RISK_HIGH)
        self.assertFalse(entry["confirmable"])
        self.assertEqual(entry["confirm_token"], "REBOOT")

    def test_no_scalar_entries_ship_by_default(self):
        scalars = [k for k, v in ALLOWLIST.items() if v["kind"] == "scalar"]
        self.assertEqual(scalars, [])
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `python3 -m unittest tests.test_encoders -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'nautel_control'`.

- [ ] **Step 4: Write `nautel_control.py` (encoders + allowlist)**

```python
"""Guarded write/control layer for nautel-webaui.

This module is imported only when control is enabled against a live source.
It never opens a socket itself; it builds frames and validates writes.
See docs/superpowers/specs/2026-09-19-guarded-write-control-design.md.
"""
import struct

from nautel_bridge import encode, MSG_SET, MSG_MAINT

RISK_HIGH = "high"       # typed-token confirm
RISK_BENIGN = "benign"   # arm -> fire


def encode_scalar_value(display, scale, signed, valuelen):
    """Wire bytes for a scalar SET: round(display/scale), signed, exact width.

    Rejects (ValueError) rather than truncating a value that does not fit.
    """
    raw = round(display / scale)
    try:
        return int(raw).to_bytes(valuelen, "little", signed=signed)
    except OverflowError as exc:
        raise ValueError(
            f"value {display} -> {raw} does not fit {valuelen} bytes "
            f"(signed={signed})") from exc


def build_set_frame(channel_id, value_bytes):
    """SET frame: 02 | channelID(u32le) | valuelen(u16le) | value."""
    payload = (struct.pack("<I", channel_id)
               + struct.pack("<H", len(value_bytes)) + value_bytes)
    return encode(MSG_SET, payload)


def build_action_frame(msg_type, action_byte):
    """MAINTENANCE/action frame: <type> | <action_byte>."""
    return encode(msg_type, bytes([action_byte]))


# The reviewed, static write allowlist. Scalars SHIP EMPTY (spec §6); the
# commented block is the required shape for adding one later (spare-unit only).
ALLOWLIST = {
    "reboot_aui": {
        "kind": "action",
        "msg_type": MSG_MAINT,
        "action_byte": 0x02,
        "risk_class": RISK_HIGH,
        "confirm_token": "REBOOT",
        "label": "Reboot AUI",
        "confirmable": False,   # no 0x0C / no read-back exists for reboot
    },
    # Example scalar entry (DO NOT enable without a real capture + owner sign-off):
    # "example_channel": {
    #     "kind": "scalar",
    #     "channel_id": 0x01000713,   # numeric wire id is the identity
    #     "valuelen": 4,              # REQUIRED, from a real AUI capture
    #     "risk_class": RISK_BENIGN,
    #     "min": -5000, "max": 5000,  # display-unit bounds, REQUIRED
    #     "readback_key": "CONTROLLER.TX_HD_VOLTS_INCREASE_VOLTS_LIMIT",
    #     "label": "Example channel",
    #     "confirmable": True,
    # },
}
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m unittest tests.test_encoders -v`
Expected: PASS (all 8).

- [ ] **Step 6: Commit**

```bash
git add nautel_bridge.py nautel_control.py tests/__init__.py tests/test_encoders.py
git commit -m "feat: frame encoders + write allowlist scaffold (no wiring)"
```

---

### Task 3: Audit log (`AuditLog`)

**Files:**
- Modify: `nautel_control.py`
- Test: `tests/test_audit.py`

**Interfaces:**
- Consumes: nothing new.
- Produces: `class AuditLog` with `__init__(self, path, echo=True)` and
  `write(self, event: dict) -> None`. Each record is one JSON object per line
  with an added `ts` (UTC ISO-8601) field; `write` flushes immediately.

- [ ] **Step 1: Write the failing test**

Create `tests/test_audit.py`:

```python
import json
import os
import tempfile
import unittest
from nautel_control import AuditLog


class TestAuditLog(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "audit.jsonl")

    def test_appends_one_json_object_per_line_with_ts(self):
        log = AuditLog(self.path, echo=False)
        log.write({"event": "prepare", "key": "reboot_aui"})
        log.write({"event": "reject", "reason": "not_allowlisted"})
        with open(self.path) as fh:
            lines = fh.read().splitlines()
        self.assertEqual(len(lines), 2)
        first = json.loads(lines[0])
        self.assertEqual(first["event"], "prepare")
        self.assertIn("ts", first)          # timestamp injected
        self.assertTrue(first["ts"].endswith("Z") or "+00:00" in first["ts"])

    def test_flushes_so_a_crash_keeps_the_record(self):
        log = AuditLog(self.path, echo=False)
        log.write({"event": "send"})
        # No close: content must already be on disk.
        with open(self.path) as fh:
            self.assertIn("send", fh.read())
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests.test_audit -v`
Expected: FAIL — `ImportError: cannot import name 'AuditLog'`.

- [ ] **Step 3: Implement `AuditLog` in `nautel_control.py`**

Add imports at the top (`import json, sys, datetime`) and the class:

```python
class AuditLog:
    """Append-only JSONL record of every write attempt (spec §8)."""

    def __init__(self, path, echo=True):
        self.path = path
        self.echo = echo

    def write(self, event):
        record = dict(event)
        record["ts"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        line = json.dumps(record, default=str)
        if self.path:
            with open(self.path, "a") as fh:
                fh.write(line + "\n")
                fh.flush()
        if self.echo:
            print("AUDIT " + line, file=sys.stderr)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m unittest tests.test_audit -v`
Expected: PASS (both).

- [ ] **Step 5: Commit**

```bash
git add nautel_control.py tests/test_audit.py
git commit -m "feat: append-only JSONL audit log"
```

---

### Task 4: `Control` gate — prepare / commit / dry-run / validation

**Files:**
- Modify: `nautel_control.py`
- Test: `tests/test_control_gate.py`

**Interfaces:**
- Consumes: `encode_scalar_value`, `build_set_frame`, `build_action_frame`,
  `ALLOWLIST`, `AuditLog`.
- Produces: `class Control` with:
  - `__init__(self, spec, send, notify, audit, allowlist=ALLOWLIST, dry_run=True, expiry=30.0, clock=time.monotonic)`
    - `spec`: object exposing `by_id: dict[int, entry]` where entry has `scale`,
      `signed`, `key`; `send`: `Callable[[bytes], None]`; `notify`:
      `Callable[[dict], None]`; `audit`: `AuditLog`.
  - `status(self) -> dict` → `{"op":"control_status", ...}`
  - `set_dry_run(self, value: bool) -> dict`
  - `prepare(self, req: dict) -> dict` → `{"op":"prepared", ...}` or `{"op":"prepared","error":...}`
  - `commit(self, request_id: str, token: str) -> dict` → `{"op":"commit_result", ...}`
  - (watcher methods `register_pending`/`note_ack`/`note_value`/`expire` are
    added in Task 5; do not implement them here)

`req` shapes accepted by `prepare`: `{"action": "<key>"}` or
`{"target": "<key>", "value": <number>}`.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_control_gate.py`:

```python
import unittest
from nautel_bridge import FrameReader, MSG_SET
from nautel_control import Control, RISK_BENIGN


class FakeSpec:
    def __init__(self):
        self.by_id = {0x01000713: {"scale": 1, "signed": True,
                                   "key": "CONTROLLER.EXAMPLE"}}


class Recorder:
    def __init__(self):
        self.sent = []
        self.audits = []
        self.notes = []

    def send(self, frame):
        self.sent.append(frame)

    def notify(self, obj):
        self.notes.append(obj)

    def write(self, event):     # duck-types AuditLog
        self.audits.append(event)


ALLOW = {
    "reboot_aui": {"kind": "action", "msg_type": 0x12, "action_byte": 0x02,
                   "risk_class": "high", "confirm_token": "REBOOT",
                   "label": "Reboot AUI", "confirmable": False},
    "ex": {"kind": "scalar", "channel_id": 0x01000713, "valuelen": 4,
           "risk_class": RISK_BENIGN, "min": -5000, "max": 5000,
           "readback_key": "CONTROLLER.EXAMPLE", "label": "Ex", "confirmable": True},
}


def make(dry_run=True):
    rec = Recorder()
    ctl = Control(FakeSpec(), rec.send, rec.notify, rec, allowlist=ALLOW,
                  dry_run=dry_run)
    return ctl, rec


class TestPrepare(unittest.TestCase):
    def test_reject_unknown_key(self):
        ctl, rec = make()
        out = ctl.prepare({"action": "format_disk"})
        self.assertIn("error", out)
        self.assertTrue(any(a["event"] == "reject" for a in rec.audits))

    def test_reject_out_of_range_scalar(self):
        ctl, rec = make()
        out = ctl.prepare({"target": "ex", "value": 999999})
        self.assertIn("error", out)

    def test_prepare_action_returns_server_computed_frame(self):
        ctl, rec = make()
        out = ctl.prepare({"action": "reboot_aui"})
        self.assertEqual(out["kind"], "action")
        self.assertEqual(out["frame_hex"], "ff02000000120 2fe".replace(" ", ""))
        self.assertEqual(out["risk"], "high")
        self.assertFalse(out["confirmable"])
        self.assertTrue(out["dry_run"])
        self.assertIn("request_id", out)

    def test_prepare_scalar_returns_frame_and_decoded(self):
        ctl, rec = make()
        out = ctl.prepare({"target": "ex", "value": -1000})
        self.assertEqual(out["kind"], "scalar")
        self.assertEqual(out["risk"], RISK_BENIGN)
        self.assertIn("-1000", out["decoded"])
        # frame_hex is the escaped wire frame (0xff -> fd 02); decode it to
        # check the value rather than substring-matching unescaped bytes.
        frame = bytes.fromhex(out["frame_hex"])
        (msg_type, payload), = FrameReader().feed(frame)
        self.assertEqual(msg_type, MSG_SET)
        # payload = channelID(4 le) + valuelen(2 le) + value(4)
        self.assertEqual(payload[-4:], bytes.fromhex("18fcffff"))


class TestCommit(unittest.TestCase):
    def test_dry_run_commit_never_sends_but_logs(self):
        ctl, rec = make(dry_run=True)
        p = ctl.prepare({"action": "reboot_aui"})
        out = ctl.commit(p["request_id"], "REBOOT")
        self.assertTrue(out["dry_run"])
        self.assertFalse(out["committed"])
        self.assertEqual(rec.sent, [])
        self.assertTrue(any(a["event"] == "dry_run_commit" for a in rec.audits))

    def test_live_commit_sends_frame(self):
        ctl, rec = make(dry_run=False)
        p = ctl.prepare({"action": "reboot_aui"})
        out = ctl.commit(p["request_id"], "REBOOT")
        self.assertTrue(out["committed"])
        self.assertEqual(len(rec.sent), 1)
        self.assertTrue(any(a["event"] == "send" for a in rec.audits))

    def test_high_risk_requires_exact_token(self):
        ctl, rec = make(dry_run=False)
        p = ctl.prepare({"action": "reboot_aui"})
        out = ctl.commit(p["request_id"], "reboot")   # wrong case
        self.assertIn("error", out)
        self.assertEqual(rec.sent, [])

    def test_benign_scalar_confirms_with_request_id_token(self):
        ctl, rec = make(dry_run=False)
        p = ctl.prepare({"target": "ex", "value": 10})
        out = ctl.commit(p["request_id"], p["request_id"])  # arm->fire echoes id
        self.assertTrue(out["committed"])

    def test_unknown_or_reused_request_rejected(self):
        ctl, rec = make(dry_run=False)
        p = ctl.prepare({"action": "reboot_aui"})
        ctl.commit(p["request_id"], "REBOOT")
        again = ctl.commit(p["request_id"], "REBOOT")   # single-use
        self.assertIn("error", again)

    def test_expired_request_rejected(self):
        t = [1000.0]
        rec = Recorder()
        ctl = Control(FakeSpec(), rec.send, rec.notify, rec, allowlist=ALLOW,
                      dry_run=False, expiry=30.0, clock=lambda: t[0])
        p = ctl.prepare({"action": "reboot_aui"})
        t[0] += 31.0
        out = ctl.commit(p["request_id"], "REBOOT")
        self.assertIn("error", out)
        self.assertEqual(rec.sent, [])


class TestDryRunToggle(unittest.TestCase):
    def test_toggle_is_audited(self):
        ctl, rec = make(dry_run=True)
        ctl.set_dry_run(False)
        self.assertFalse(ctl.status()["dry_run"])
        self.assertTrue(any(a["event"] == "set_dry_run" for a in rec.audits))
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m unittest tests.test_control_gate -v`
Expected: FAIL — `ImportError: cannot import name 'Control'`.

- [ ] **Step 3: Implement `Control` (gate portion) in `nautel_control.py`**

Add `import time, uuid` at the top, then:

```python
class Control:
    """Server-side write gate: allowlist + dry-run + confirm + audit (spec §5.1)."""

    def __init__(self, spec, send, notify, audit, allowlist=ALLOWLIST,
                 dry_run=True, expiry=30.0, clock=time.monotonic):
        self.spec = spec
        self._send = send
        self._notify = notify
        self._audit = audit
        self.allowlist = allowlist
        self.dry_run = dry_run
        self.expiry = expiry
        self._clock = clock
        self._pending_prepared = {}   # request_id -> prepared dict + meta
        self._pending_confirm = {}    # request_id -> {channel_id, readback_key, ...}

    # ---- status / dry-run -------------------------------------------------
    def status(self):
        return {
            "op": "control_status", "enabled": True, "dry_run": self.dry_run,
            "actions": [{"key": k, "label": v["label"], "risk": v["risk_class"]}
                        for k, v in self.allowlist.items() if v["kind"] == "action"],
            "scalars": [{"key": k, "label": v["label"], "risk": v["risk_class"],
                         "min": v["min"], "max": v["max"]}
                        for k, v in self.allowlist.items() if v["kind"] == "scalar"],
            "authenticated": False,
            "note": "login does not gate writes; this client is the only safety layer",
        }

    def set_dry_run(self, value):
        self.dry_run = bool(value)
        self._audit.write({"event": "set_dry_run", "dry_run": self.dry_run})
        return self.status()

    # ---- prepare ----------------------------------------------------------
    def _reject(self, reason, **extra):
        self._audit.write({"event": "reject", "reason": reason, **extra})
        return {"error": reason, **extra}

    def prepare(self, req):
        key = req.get("action") or req.get("target")
        entry = self.allowlist.get(key)
        if entry is None:
            return {"op": "prepared", **self._reject("not_allowlisted", key=key)}
        if entry["kind"] == "action":
            frame = build_action_frame(entry["msg_type"], entry["action_byte"])
            decoded, channel_id, readback_key = entry["label"], None, None
        else:
            spec_entry = self.spec.by_id.get(entry["channel_id"])
            if spec_entry is None:
                return {"op": "prepared",
                        **self._reject("unknown_channel", key=key)}
            value = req.get("value")
            if value is None or not (entry["min"] <= value <= entry["max"]):
                return {"op": "prepared",
                        **self._reject("out_of_range", key=key, value=value)}
            try:
                vb = encode_scalar_value(value, spec_entry["scale"],
                                         spec_entry["signed"], entry["valuelen"])
            except ValueError as exc:
                return {"op": "prepared",
                        **self._reject("encode_failed", key=key, detail=str(exc))}
            frame = build_set_frame(entry["channel_id"], vb)
            decoded = f"{entry['label']} = {value}"
            channel_id, readback_key = entry["channel_id"], entry["readback_key"]

        request_id = uuid.uuid4().hex
        token = entry["confirm_token"] if entry["risk_class"] == RISK_HIGH \
            else request_id
        prepared = {
            "op": "prepared", "request_id": request_id, "kind": entry["kind"],
            "label": entry["label"], "decoded": decoded,
            "frame_hex": frame.hex(), "risk": entry["risk_class"],
            "dry_run": self.dry_run, "expires_in": self.expiry,
            "confirmable": entry["confirmable"],
        }
        self._pending_prepared[request_id] = {
            "frame": frame, "token": token, "channel_id": channel_id,
            "readback_key": readback_key, "confirmable": entry["confirmable"],
            "expires_at": self._clock() + self.expiry, "key": key,
        }
        self._audit.write({"event": "prepare", "request_id": request_id,
                           "key": key, "frame_hex": frame.hex(),
                           "dry_run": self.dry_run})
        return prepared

    # ---- commit -----------------------------------------------------------
    def commit(self, request_id, token):
        meta = self._pending_prepared.pop(request_id, None)   # single-use
        if meta is None:
            return {"op": "commit_result",
                    **self._reject("unknown_request", request_id=request_id)}
        if self._clock() > meta["expires_at"]:
            return {"op": "commit_result",
                    **self._reject("expired", request_id=request_id)}
        if token != meta["token"]:
            return {"op": "commit_result",
                    **self._reject("bad_token", request_id=request_id)}

        if self.dry_run:
            self._audit.write({"event": "dry_run_commit", "request_id": request_id,
                               "key": meta["key"], "frame_hex": meta["frame"].hex()})
            return {"op": "commit_result", "request_id": request_id,
                    "dry_run": True, "committed": False,
                    "frame_hex": meta["frame"].hex(), "awaiting_confirmation": False}

        # Live: audit BEFORE the send so a crash mid-send still records intent.
        self._audit.write({"event": "send", "request_id": request_id,
                           "key": meta["key"], "frame_hex": meta["frame"].hex()})
        if meta["confirmable"]:
            self.register_pending(request_id, meta["channel_id"],
                                  meta["readback_key"])
        self._send(meta["frame"])
        return {"op": "commit_result", "request_id": request_id, "dry_run": False,
                "committed": True, "frame_hex": meta["frame"].hex(),
                "awaiting_confirmation": bool(meta["confirmable"])}

    # register_pending / note_ack / note_value / expire are added in Task 5.
    def register_pending(self, request_id, channel_id, readback_key):
        pass  # replaced in Task 5
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m unittest tests.test_control_gate -v`
Expected: PASS (all).

- [ ] **Step 5: Commit**

```bash
git add nautel_control.py tests/test_control_gate.py
git commit -m "feat: Control gate — prepare/commit/dry-run/allowlist/expiry/tokens"
```

---

### Task 5: Confirmation watcher (`0x0C` receipt + read-back), pure core

**Files:**
- Modify: `nautel_control.py` (replace the stub `register_pending`; add
  `note_ack`, `note_value`, `expire`, and a `confirm_timeout` attribute)
- Test: `tests/test_watcher.py`

**Interfaces:**
- Consumes: `Control` from Task 4; `self._notify`, `self._audit`, `self._clock`.
- Produces:
  - `register_pending(self, request_id, channel_id, readback_key) -> None`
  - `note_ack(self, channel_id: int) -> None` — matches the oldest un-acked
    pending with that `channel_id`; emits `{"op":"confirmation","state":"received"}`
  - `note_value(self, key: str, value) -> None` — matches a pending whose
    `readback_key == key`; emits `state":"applied"` and clears it
  - `expire(self, now=None) -> None` — pending older than `confirm_timeout`
    emits `state":"timeout"` (UNCONFIRMED, never rejected) and clears; also drops
    expired `_pending_prepared`
  - `__init__` gains `confirm_timeout=10.0`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_watcher.py`:

```python
import unittest
from nautel_control import Control, RISK_BENIGN

CID = 0x01000713
RBK = "CONTROLLER.EXAMPLE"


class FakeSpec:
    by_id = {CID: {"scale": 1, "signed": True, "key": RBK}}


class Rec:
    def __init__(self):
        self.notes = []
        self.audits = []
    def send(self, f): pass
    def notify(self, o): self.notes.append(o)
    def write(self, e): self.audits.append(e)


ALLOW = {"ex": {"kind": "scalar", "channel_id": CID, "valuelen": 4,
                "risk_class": RISK_BENIGN, "min": -5000, "max": 5000,
                "readback_key": RBK, "label": "Ex", "confirmable": True}}


def armed():
    rec = Rec()
    t = [1000.0]
    ctl = Control(FakeSpec(), rec.send, rec.notify, rec, allowlist=ALLOW,
                  dry_run=False, clock=lambda: t[0])
    ctl.confirm_timeout = 10.0
    p = ctl.prepare({"target": "ex", "value": 10})
    ctl.commit(p["request_id"], p["request_id"])   # sends + registers pending
    return ctl, rec, t, p["request_id"]


class TestWatcher(unittest.TestCase):
    def test_ack_marks_received(self):
        ctl, rec, t, rid = armed()
        ctl.note_ack(CID)
        states = [n["state"] for n in rec.notes if n["op"] == "confirmation"]
        self.assertIn("received", states)

    def test_readback_marks_applied_and_clears(self):
        ctl, rec, t, rid = armed()
        ctl.note_ack(CID)
        ctl.note_value(RBK, 10)
        states = [n["state"] for n in rec.notes if n["op"] == "confirmation"]
        self.assertIn("applied", states)
        # applied clears it: a later expire must not also fire timeout
        t[0] += 100
        ctl.expire()
        self.assertNotIn("timeout",
                         [n["state"] for n in rec.notes if n["op"] == "confirmation"])

    def test_timeout_is_unconfirmed_not_rejected(self):
        ctl, rec, t, rid = armed()
        t[0] += 11.0
        ctl.expire()
        conf = [n for n in rec.notes if n["op"] == "confirmation"]
        self.assertEqual(conf[-1]["state"], "timeout")
        self.assertNotIn("rejected", conf[-1].get("detail", "").lower())

    def test_ack_for_other_channel_does_not_match(self):
        ctl, rec, t, rid = armed()
        ctl.note_ack(0xDEADBEEF)
        self.assertNotIn("received",
                         [n["state"] for n in rec.notes if n["op"] == "confirmation"])
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m unittest tests.test_watcher -v`
Expected: FAIL — `note_ack`/`note_value`/`expire` missing (AttributeError).

- [ ] **Step 3: Implement the watcher in `nautel_control.py`**

Add `confirm_timeout=10.0` to `__init__`'s signature and
`self.confirm_timeout = confirm_timeout` in the body. Replace the stub
`register_pending` and add the three methods:

```python
    def register_pending(self, request_id, channel_id, readback_key):
        self._pending_confirm[request_id] = {
            "channel_id": channel_id, "readback_key": readback_key,
            "acked": False, "sent_at": self._clock(),
        }

    def _emit(self, request_id, state, detail):
        self._audit.write({"event": state, "request_id": request_id,
                           "detail": detail})
        self._notify({"op": "confirmation", "request_id": request_id,
                      "state": state, "detail": detail})

    def note_ack(self, channel_id):
        for rid, p in self._pending_confirm.items():
            if p["channel_id"] == channel_id and not p["acked"]:
                p["acked"] = True
                self._emit(rid, "received", f"0x0C ack for 0x{channel_id:08x}")
                return

    def note_value(self, key, value):
        for rid, p in list(self._pending_confirm.items()):
            if p["readback_key"] == key:
                del self._pending_confirm[rid]
                self._emit(rid, "applied", f"read-back {key}={value}")
                return

    def expire(self, now=None):
        now = self._clock() if now is None else now
        for rid, p in list(self._pending_confirm.items()):
            if now - p["sent_at"] > self.confirm_timeout:
                del self._pending_confirm[rid]
                self._emit(rid, "timeout",
                           f"no confirmation in {self.confirm_timeout}s (UNCONFIRMED)")
        for rid, m in list(self._pending_prepared.items()):
            if now > m["expires_at"]:
                del self._pending_prepared[rid]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m unittest tests.test_watcher -v`
Expected: PASS (all).

- [ ] **Step 5: Run the whole control test suite**

Run: `python3 -m unittest discover -t . -s tests -v`
Expected: PASS (encoders + audit + gate + watcher).

- [ ] **Step 6: Commit**

```bash
git add nautel_control.py tests/test_watcher.py
git commit -m "feat: confirmation watcher — 0x0C receipt + read-back, timeout=unconfirmed"
```

---

### Task 6: `LiveSource.send_frame` + `0x0C`/read-back routing

**Files:**
- Modify: `nautel_bridge.py` — `LiveSource` (`__init__` ~451, `run` loop ~476-484,
  `_handle_session` ~486)
- Test: `tests/test_livesource_routing.py`

**Interfaces:**
- Consumes: `MSG_SETACK` (Task 2), a `Control`-like object exposing
  `note_ack(channel_id)`.
- Produces:
  - `LiveSource.control` attribute (default `None`)
  - `LiveSource.send_frame(self, frame: bytes) -> None` — `self.writer.write(frame)`
    (buffered; drained by the run loop). Raises if `self.writer is None`.
  - In the receive loop, a `MSG_SETACK` frame calls
    `self.control.note_ack(<channel_id from payload[:4] le>)` when `control` is set.

Read-back routing lives in `Server.broadcast` (Task 7), not here — `LiveSource`
already forwards values via `on_sample`.

- [ ] **Step 1: Write the failing test**

Create `tests/test_livesource_routing.py`:

```python
import struct
import unittest
from nautel_bridge import LiveSource, Spec, encode, MSG_SETACK


class FakeWriter:
    def __init__(self): self.buf = b""
    def write(self, data): self.buf += data


class SpyControl:
    def __init__(self): self.acks = []
    def note_ack(self, cid): self.acks.append(cid)


def make_source():
    src = LiveSource("h", 1, "u", "", Spec(""),
                     lambda *a: None, lambda *a: None)
    return src


class TestSendFrame(unittest.TestCase):
    def test_send_frame_writes_bytes(self):
        src = make_source()
        src.writer = FakeWriter()
        src.send_frame(b"\xff\x02\xfe")
        self.assertEqual(src.writer.buf, b"\xff\x02\xfe")

    def test_send_frame_without_writer_raises(self):
        src = make_source()
        with self.assertRaises(Exception):
            src.send_frame(b"\x00")


class TestSetAckRouting(unittest.TestCase):
    def test_setack_frame_routes_channel_id_to_control(self):
        src = make_source()
        src.control = SpyControl()
        # A 0x0C frame carries the channel id (u32le) as payload.
        payload = struct.pack("<I", 0x040b0026)
        src._route_frame(MSG_SETACK, payload)
        self.assertEqual(src.control.acks, [0x040b0026])

    def test_setack_without_control_is_ignored(self):
        src = make_source()
        src.control = None
        src._route_frame(MSG_SETACK, struct.pack("<I", 1))  # must not raise
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests.test_livesource_routing -v`
Expected: FAIL — `send_frame`/`_route_frame`/`control` missing.

- [ ] **Step 3: Implement in `nautel_bridge.py`**

In `LiveSource.__init__`, after `self.session_ack = None` add:

```python
        self.control = None
```

Add methods to `LiveSource`:

```python
    def send_frame(self, frame):
        """Write one already-encoded frame. Only Control (validated) calls this.

        write() buffers; the running read loop drains on its next await. Raises
        if there is no live connection.
        """
        if self.writer is None:
            raise RuntimeError("no live connection")
        self.writer.write(frame)

    def _route_frame(self, msg_type, payload):
        """Non-DATA frames: session handshake, plus the 0x0C SET-ack."""
        if msg_type == MSG_SETACK:
            if self.control is not None and len(payload) >= 4:
                self.control.note_ack(struct.unpack_from("<I", payload, 0)[0])
            return
        self._handle_session(msg_type, payload)
```

In `run`, change the non-DATA branch from `self._handle_session(...)` to
`self._route_frame(...)`:

```python
            for msg_type, payload in frames.feed(chunk):
                if msg_type == MSG_DATA:
                    self.handle(payload)
                else:
                    self._route_frame(msg_type, payload)
```

Ensure `MSG_SETACK` is imported/defined (added in Task 2, same module).

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m unittest tests.test_livesource_routing -v`
Expected: PASS (all 4).

- [ ] **Step 5: Commit**

```bash
git add nautel_bridge.py tests/test_livesource_routing.py
git commit -m "feat: LiveSource.send_frame + 0x0C ack routing to Control"
```

---

### Task 7: Server ops + read-back hook + `main()` wiring, banner, mutual exclusion

**Files:**
- Modify: `nautel_bridge.py` — `Server.__init__` (~700), `Server.broadcast` (~715),
  `Server._websocket` dispatch (~779-784), `main()` (~849-898)
- Test: `tests/test_server_control.py`

**Interfaces:**
- Consumes: `Control` (Tasks 4–5), `LiveSource.send_frame`/`control` (Task 6),
  `AuditLog` (Task 3).
- Produces:
  - `Server.control` attribute (default `None`)
  - `Server.push_control(self, obj: dict) -> None` → `self._push(obj)`
  - `Server.broadcast` calls `self.control.note_value(key, value)` when control set
  - `Server.handle_control_op(self, request: dict) -> dict | None` — pure dispatch
    for `control_status` / `prepare` / `commit` / `set_dry_run`; returns
    `{"op": <op>, "error": "control_disabled"}` when `self.control is None`
  - `_websocket` calls `handle_control_op` for those ops and writes the result
  - `main()`: `--enable-control`, `--audit-log PATH`; refuses `--demo`/`--replay`
    with control; constructs `Control` only in the live branch; a periodic
    `control.expire()` task; a stderr banner

- [ ] **Step 1: Write the failing tests**

Create `tests/test_server_control.py`:

```python
import unittest
from nautel_bridge import Server, Spec


class SpyControl:
    def __init__(self): self.values = []
    def status(self): return {"op": "control_status", "enabled": True}
    def prepare(self, req): return {"op": "prepared", "echo": req}
    def commit(self, rid, tok): return {"op": "commit_result", "rid": rid}
    def set_dry_run(self, v): return {"op": "control_status", "dry_run": v}
    def note_value(self, key, value): self.values.append((key, value))


class TestHandleControlOp(unittest.TestCase):
    def test_disabled_when_no_control(self):
        srv = Server(Spec(""))            # control is None
        out = srv.handle_control_op({"op": "prepare", "action": "reboot_aui"})
        self.assertEqual(out, {"op": "prepare", "error": "control_disabled"})

    def test_status_prepare_commit_dispatch(self):
        srv = Server(Spec("")); srv.control = SpyControl()
        self.assertEqual(srv.handle_control_op({"op": "control_status"})["enabled"], True)
        self.assertEqual(
            srv.handle_control_op({"op": "prepare", "action": "reboot_aui"})["op"],
            "prepared")
        self.assertEqual(
            srv.handle_control_op({"op": "commit", "request_id": "x",
                                   "token": "REBOOT"})["op"], "commit_result")

    def test_non_control_op_returns_none(self):
        srv = Server(Spec("")); srv.control = SpyControl()
        self.assertIsNone(srv.handle_control_op({"op": "subscribe", "keys": []}))

    def test_broadcast_feeds_readback_when_control_set(self):
        srv = Server(Spec("")); srv.control = SpyControl()
        srv.broadcast("CONTROLLER.EXAMPLE", 123, 10)
        self.assertEqual(srv.control.values, [("CONTROLLER.EXAMPLE", 10)])

    def test_broadcast_safe_without_control(self):
        srv = Server(Spec(""))            # control is None
        srv.broadcast("K", 1, 2)          # must not raise
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests.test_server_control -v`
Expected: FAIL — `handle_control_op` missing.

- [ ] **Step 3: Implement `Server` changes in `nautel_bridge.py`**

In `Server.__init__`, after `self.clients = set()` add:

```python
        self.control = None
```

In `Server.broadcast`, after the existing `self._push({...})` line, add the
read-back hook:

```python
    def broadcast(self, key, ts, value):
        self._push({"k": key, "t": ts, "v": value})
        if self.control is not None:
            self.control.note_value(key, value)
```

Add two methods to `Server`:

```python
    def push_control(self, obj):
        self._push(obj)

    def handle_control_op(self, request):
        op = request.get("op")
        if op not in ("control_status", "prepare", "commit", "set_dry_run"):
            return None
        if self.control is None:
            return {"op": op, "error": "control_disabled"}
        if op == "control_status":
            return self.control.status()
        if op == "prepare":
            return self.control.prepare(request)
        if op == "commit":
            return self.control.commit(request.get("request_id"),
                                       request.get("token"))
        return self.control.set_dry_run(request.get("value"))
```

In `_websocket`, replace the subscribe-only dispatch with:

```python
                if request.get("op") == "subscribe":
                    await self.source.subscribe(request.get("keys", []))
                    continue
                result = self.handle_control_op(request)
                if result is not None:
                    writer.write(ws_text(json.dumps(result)))
                    await writer.drain()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m unittest tests.test_server_control -v`
Expected: PASS (all 5).

- [ ] **Step 5: Wire `main()` — flags, mutual exclusion, Control, banner, expiry task**

In `main()` add arguments after `--probe-seconds`:

```python
    ap.add_argument("--enable-control", action="store_true",
                    help="enable the guarded write path (live mode only; "
                         "dry-run by default). Never use against an on-air unit.")
    ap.add_argument("--audit-log", default=os.path.join(HERE, "control-audit.jsonl"),
                    help="append-only JSONL audit of every write attempt")
```

After the `if not (args.host or args.replay or args.demo):` check, add:

```python
    if args.enable_control and (args.demo or args.replay):
        ap.error("--enable-control cannot be combined with --demo/--replay")
```

In the source-construction block, after the live `server.source = LiveSource(...)`
assignment (the `else:` branch), add control wiring **inside that else branch
only**:

```python
        if args.enable_control:
            from nautel_control import Control, AuditLog
            live = server.source
            audit = AuditLog(args.audit_log)
            server.control = Control(spec, live.send_frame,
                                     server.push_control, audit)
            live.control = server.control
            print("\n*** CONTROL ENABLED ***  dry-run=ON  "
                  f"allowlist={list(server.control.allowlist)}\n"
                  "    Writes go to a REAL transmitter. Login does NOT gate "
                  "writes — this client is the only safety layer.\n"
                  "    Validate on a SPARE unit only; never on-air.\n",
                  file=sys.stderr)
```

Replace the final `await asyncio.gather(...)` with a version that also runs the
expiry ticker when control is on:

```python
    tasks = [http.serve_forever(), server.source.run()]
    if server.control is not None:
        async def _expire_loop():
            while True:
                await asyncio.sleep(1.0)
                server.control.expire()
        tasks.append(_expire_loop())
    await asyncio.gather(*tasks)
```

- [ ] **Step 6: Verify demo/replay refuse control, and syntax is clean**

Run: `python3 nautel_bridge.py --demo --enable-control`
Expected: exits non-zero with "cannot be combined with --demo/--replay".

Run: `python3 -c "import nautel_bridge, nautel_control"`
Expected: no error (import-time wiring is clean; no circular import).

- [ ] **Step 7: Run the full suite**

Run: `python3 -m unittest discover -t . -s tests -v`
Expected: PASS (all files).

- [ ] **Step 8: Commit**

```bash
git add nautel_bridge.py tests/test_server_control.py
git commit -m "feat: Server control ops + read-back hook + --enable-control wiring"
```

---

### Task 8: Control panel UI in `aui.html`

**Files:**
- Modify: `aui.html` (footer buttons region; add a control panel + JS)
- Manual verification (no unit test; front end has no test harness in this repo)

**Interfaces:**
- Consumes (over the existing WebSocket): sends `{"op":"control_status"}`,
  `{"op":"prepare",...}`, `{"op":"commit",...}`, `{"op":"set_dry_run",...}`;
  receives `control_status`, `prepared`, `commit_result`, `confirmation`.
- Produces: a control panel shown only when `control_status.enabled` is true.

Behavior required:
- On WS open, send `{"op":"control_status"}`. If the reply has `enabled:true`,
  reveal the panel; otherwise keep it hidden (so demo/replay/read-only show
  nothing). The existing footer RF On/RF Off/Reset buttons **stay disabled** —
  RF is out of scope; do not wire them.
- Show a persistent **dry-run banner** reflecting `control_status.dry_run`, and
  a toggle that sends `{"op":"set_dry_run","value":<bool>}`. When dry-run is on,
  the banner reads "DRY-RUN: no frames are sent"; when off, a red "LIVE WRITES"
  banner and the honesty note from `control_status.note`.
- Render one **Reboot AUI** button (from `actions`). Clicking it sends
  `{"op":"prepare","action":"reboot_aui"}`; on the `prepared` reply, show a
  modal with `decoded`, `frame_hex`, and — because `confirmable:false` — the
  text "No confirmation available for reboot; observe the unit." Require typing
  the token `REBOOT` to enable Confirm; Confirm sends
  `{"op":"commit","request_id":...,"token":"REBOOT"}`.
- Render scalar controls from `scalars` **only when the list is non-empty**
  (empty in v1 → none shown). Each uses arm→fire: first click ARMS (button
  shows the server `decoded` + `frame_hex` + a ~7s countdown); a second click
  within the window sends `{"op":"commit","request_id":...,"token":<request_id>}`.
- On `commit_result`: if `dry_run`, show "DRY-RUN — would have sent <frame_hex>";
  else show "sent". On `confirmation`, update the row: `received` → "ack ✓",
  `applied` → "applied ✓ (<detail>)", `timeout` → "UNCONFIRMED (<detail>)" — a
  warning style, never a success/red-error style.

- [ ] **Step 1: Add the panel markup**

In `aui.html`, near the footer, add a hidden container (styles to match the
existing dashboard):

```html
<div id="control-panel" hidden>
  <div id="control-banner"></div>
  <div id="control-actions"></div>
  <div id="control-scalars"></div>
  <div id="control-log"></div>
</div>
<div id="control-modal" hidden>
  <div id="control-modal-body"></div>
  <input id="control-token" placeholder="type token to confirm" />
  <button id="control-confirm" disabled>Confirm</button>
  <button id="control-cancel">Cancel</button>
</div>
```

- [ ] **Step 2: Add the control JS**

In the page's existing script, after the WebSocket (`ws`) is created and its
`onmessage`/`onopen` are set up, integrate:

```javascript
// --- guarded control (only visible when the server reports it enabled) ---
let controlDryRun = true, pendingPrepared = null, armTimer = null;

function sendOp(obj) { ws.send(JSON.stringify(obj)); }

// Call on ws open:
function requestControlStatus() { sendOp({op: "control_status"}); }

// Route these ops inside the existing ws.onmessage handler:
function handleControlMessage(m) {
  if (m.op === "control_status") {
    document.getElementById("control-panel").hidden = !m.enabled;
    if (!m.enabled) return true;
    controlDryRun = m.dry_run;
    renderBanner(m);
    renderActions(m.actions || []);
    renderScalars(m.scalars || []);
    return true;
  }
  if (m.op === "prepared") { onPrepared(m); return true; }
  if (m.op === "commit_result") { logLine(m.dry_run
      ? "DRY-RUN — would have sent " + m.frame_hex : "sent " + m.frame_hex);
      return true; }
  if (m.op === "confirmation") { onConfirmation(m); return true; }
  return false;   // not a control message; let existing handling run
}

function renderBanner(m) {
  const b = document.getElementById("control-banner");
  b.textContent = controlDryRun
    ? "DRY-RUN: no frames are sent"
    : "LIVE WRITES — " + (m.note || "");
  b.className = controlDryRun ? "ok" : "danger";
  // (add a checkbox that calls sendOp({op:"set_dry_run", value:<checked?false:true>}))
}

function renderActions(actions) {
  const host = document.getElementById("control-actions");
  host.innerHTML = "";
  actions.forEach(a => {
    const btn = document.createElement("button");
    btn.textContent = a.label;
    btn.onclick = () => sendOp({op: "prepare", action: a.key});
    host.appendChild(btn);
  });
}

function renderScalars(scalars) {
  const host = document.getElementById("control-scalars");
  host.innerHTML = "";                 // empty in v1 -> nothing rendered
  scalars.forEach(s => {
    const wrap = document.createElement("div");
    const input = document.createElement("input");
    input.type = "number"; input.min = s.min; input.max = s.max;
    const btn = document.createElement("button");
    btn.textContent = s.label;
    btn.onclick = () => sendOp({op: "prepare", target: s.key,
                                value: Number(input.value)});
    wrap.appendChild(input); wrap.appendChild(btn); host.appendChild(wrap);
  });
}

function onPrepared(m) {
  if (m.error) { logLine("rejected: " + m.error); return; }
  pendingPrepared = m;
  if (m.risk === "high") {             // typed-token modal (reboot)
    const body = document.getElementById("control-modal-body");
    body.replaceChildren();            // safe: build nodes, no innerHTML injection
    const line = (t) => { const d = document.createElement("div");
                          d.textContent = t; body.appendChild(d); };
    line(m.decoded);
    line("frame: " + m.frame_hex);
    if (!m.confirmable) line("No confirmation available; observe the unit.");
    document.getElementById("control-token").value = "";
    document.getElementById("control-confirm").disabled = true;
    document.getElementById("control-modal").hidden = false;
  } else {                             // benign scalar: arm -> fire
    armFire(m);
  }
}

document.getElementById("control-token").oninput = (e) => {
  document.getElementById("control-confirm").disabled =
    (e.target.value !== "REBOOT");    // exact token; server re-checks anyway
};
document.getElementById("control-confirm").onclick = () => {
  sendOp({op: "commit", request_id: pendingPrepared.request_id,
          token: document.getElementById("control-token").value});
  document.getElementById("control-modal").hidden = true;
};
document.getElementById("control-cancel").onclick = () =>
  document.getElementById("control-modal").hidden = true;

function armFire(m) {
  clearTimeout(armTimer);
  logLine("ARMED " + m.decoded + " (" + m.frame_hex + ") — click again within 7s");
  const fire = () => { sendOp({op: "commit", request_id: m.request_id,
                               token: m.request_id}); cleanup(); };
  const cleanup = () => { clearTimeout(armTimer);
                          document.getElementById("control-scalars")
                            .removeEventListener("click", fire, true); };
  document.getElementById("control-scalars").addEventListener("click", fire,
                                                              {once: true, capture: true});
  armTimer = setTimeout(() => { cleanup(); logLine("disarmed"); }, 7000);
}

function onConfirmation(m) {
  const style = m.state === "timeout" ? "warn"
              : (m.state === "applied" || m.state === "received") ? "ok" : "warn";
  logLine("[" + m.state + "] " + (m.detail || ""), style);
}

function logLine(text, style) {
  const el = document.createElement("div");
  el.textContent = text; if (style) el.className = style;
  document.getElementById("control-log").appendChild(el);
}
```

Then, inside the existing `ws.onmessage` handler, before the current
value-dispatch logic, add:

```javascript
  if (handleControlMessage(m)) return;
```

and inside the existing `ws.onopen`, add `requestControlStatus();`.

- [ ] **Step 3: Manual verification — demo mode hides the panel**

Run: `python3 nautel_bridge.py --demo --spec ./.tx_spec.cache.xml` (or an
existing cached spec), open `http://localhost:8531/`.
Expected: the dashboard loads; **the control panel stays hidden** (no
`control_status.enabled`); RF/Reset footer buttons remain disabled.

- [ ] **Step 4: Manual verification — panel logic without hardware**

Temporarily confirm the enabled UI renders by pointing at a spec and forcing a
status: in the browser console run
`handleControlMessage({op:"control_status",enabled:true,dry_run:true,actions:[{key:"reboot_aui",label:"Reboot AUI",risk:"high"}],scalars:[],note:"login does not gate writes"})`.
Expected: the panel appears, a DRY-RUN banner shows, a "Reboot AUI" button
appears, and clicking it (with a live control it would round-trip; here it just
sends the op) opens the typed-token modal requiring `REBOOT`. Then reload to
discard the injected state.

- [ ] **Step 5: Commit**

```bash
git add aui.html
git commit -m "feat: guarded control panel UI (hidden unless server enables control)"
```

---

## Self-Review (completed by plan author)

**Spec coverage:** §1 context → Tasks 6–7 wiring; §2 evidence/`0x0C` → Task 1
doc + Tasks 5–6 implementation; §3 constraints 1–7 → §Global Constraints +
Tasks 4 (allowlist/dry-run), 3 (audit), 7 (flag/mutual-exclusion), 6/7
(structural impossibility); §4 decisions → Tasks 2,4,8; §5 architecture → Tasks
4–7; §6 allowlist schema → Task 2; §7 WS schema → Tasks 4,7,8; §8 dry-run/audit
→ Tasks 3–4; §9 CLI → Task 7; §10 testing → tests in every code task; §11
out-of-scope → not built (RF buttons stay disabled, Task 8; no scalar entries,
Task 2); §12 order → Tasks 1→8. No uncovered requirement.

**Placeholder scan:** no TBD/TODO; every code step has real code; the allowlist
scalar block is an intentionally-commented example (v1 ships empty, per spec),
not a placeholder to fill.

**Type consistency:** `Control(spec, send, notify, audit, allowlist, dry_run,
expiry, clock, confirm_timeout)`; `prepare(req)`, `commit(request_id, token)`,
`register_pending(request_id, channel_id, readback_key)`, `note_ack(channel_id)`,
`note_value(key, value)`, `expire(now=None)`, `status()`, `set_dry_run(value)`;
`LiveSource.send_frame(frame)`, `LiveSource.control`, `LiveSource._route_frame`;
`Server.control`, `Server.push_control(obj)`, `Server.handle_control_op(request)`;
`encode_scalar_value(display, scale, signed, valuelen)`,
`build_set_frame(channel_id, value_bytes)`, `build_action_frame(msg_type,
action_byte)`; constant `MSG_SET, MSG_SETACK, MSG_MAINT = 0x02, 0x0C, 0x12`.
Names are consistent across tasks.

## Hardware step (out of this plan, gated on the owner)

Only after Tasks 1–8 pass, and **only on the spare unit**, add one benign,
read-back-able scalar to `ALLOWLIST` (from a real AUI capture of that channel),
then run one dry-run → real-write → read-back cycle. Never RF, power, presets,
or an on-air unit. This step is not a task here; it is owner-driven validation.
