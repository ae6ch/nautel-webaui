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
