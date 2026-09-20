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

    def test_non_numeric_value_rejected(self):
        ctl, rec = make()
        out = ctl.prepare({"target": "ex", "value": "x"})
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
