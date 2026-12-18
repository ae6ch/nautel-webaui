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
