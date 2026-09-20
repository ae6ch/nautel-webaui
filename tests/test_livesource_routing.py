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
