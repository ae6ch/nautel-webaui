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

    def test_stale_or_wrong_value_readback_does_not_apply(self):
        ctl, rec, t, rid = armed()
        ctl.note_ack(CID)
        ctl.note_value(RBK, 0)     # stale/old value, differs by >tolerance
        self.assertNotIn("applied",
                         [n["state"] for n in rec.notes if n["op"] == "confirmation"])
        ctl.note_value(RBK, 10)    # matches commanded value -> applied
        self.assertIn("applied",
                      [n["state"] for n in rec.notes if n["op"] == "confirmation"])
