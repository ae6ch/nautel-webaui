"""Guarded write/control layer for nautel-webaui.

This module is imported only when control is enabled against a live source.
It never opens a socket itself; it builds frames and validates writes.
See docs/superpowers/specs/2026-09-19-guarded-write-control-design.md.
"""
import datetime
import json
import struct
import sys
import time
import uuid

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


class Control:
    """Server-side write gate: allowlist + dry-run + confirm + audit (spec §5.1)."""

    def __init__(self, spec, send, notify, audit, allowlist=ALLOWLIST,
                 dry_run=True, expiry=30.0, clock=time.monotonic,
                 confirm_timeout=10.0):
        self.spec = spec
        self._send = send
        self._notify = notify
        self._audit = audit
        self.allowlist = allowlist
        self.dry_run = dry_run
        self.expiry = expiry
        self._clock = clock
        self.confirm_timeout = confirm_timeout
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
            value = None
        else:
            spec_entry = self.spec.by_id.get(entry["channel_id"])
            if spec_entry is None:
                return {"op": "prepared",
                        **self._reject("unknown_channel", key=key)}
            value = req.get("value")
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                return {"op": "prepared",
                        **self._reject("bad_value", key=key, value=value)}
            if not (entry["min"] <= value <= entry["max"]):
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
            "value": value,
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
                                  meta["readback_key"], meta.get("value"))
        self._send(meta["frame"])
        return {"op": "commit_result", "request_id": request_id, "dry_run": False,
                "committed": True, "frame_hex": meta["frame"].hex(),
                "awaiting_confirmation": bool(meta["confirmable"])}

    # ---- confirmation watcher (0x0C receipt + read-back) -------------------
    def register_pending(self, request_id, channel_id, readback_key, expected=None):
        self._pending_confirm[request_id] = {
            "channel_id": channel_id, "readback_key": readback_key,
            "expected": expected, "acked": False, "sent_at": self._clock(),
        }

    def _emit(self, request_id, state, detail):
        self._audit.write({"event": state, "request_id": request_id,
                           "detail": detail})
        self._notify({"op": "confirmation", "request_id": request_id,
                      "state": state, "detail": detail})

    def note_ack(self, channel_id):
        # oldest un-acked match wins (dict preserves insertion order on Python 3.7+)
        for rid, p in self._pending_confirm.items():
            if p["channel_id"] == channel_id and not p["acked"]:
                p["acked"] = True
                self._emit(rid, "received", f"0x0C ack for 0x{channel_id:08x}")
                return

    def note_value(self, key, value):
        for rid, p in list(self._pending_confirm.items()):
            if p["readback_key"] != key:
                continue
            expected = p.get("expected")
            if expected is not None and not self._value_matches(
                    p["channel_id"], value, expected):
                continue  # stale or non-matching sample; keep waiting for the applied value
            del self._pending_confirm[rid]
            self._emit(rid, "applied", f"read-back {key}={value}")
            return

    def _value_matches(self, channel_id, value, expected):
        entry = self.spec.by_id.get(channel_id) if channel_id is not None else None
        tol = abs(entry["scale"]) if entry and entry.get("scale") else 0.0
        try:
            return abs(value - expected) <= tol
        except TypeError:
            return value == expected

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
