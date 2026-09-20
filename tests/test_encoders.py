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
