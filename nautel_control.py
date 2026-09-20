"""Guarded write/control layer for nautel-webaui.

This module is imported only when control is enabled against a live source.
It never opens a socket itself; it builds frames and validates writes.
See docs/superpowers/specs/2026-09-19-guarded-write-control-design.md.
"""
import datetime
import json
import struct
import sys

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
