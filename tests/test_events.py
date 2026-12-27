import json
import unittest

from soc_harness.events import MAX_LINE_BYTES, EventError, parse_line, parse_record, parse_timestamp

GOOD = {"timestamp": "2026-12-23T14:20:47+04:00", "username": "alice",
        "source_ip": "192.0.2.1", "event": "login_failed"}


class EventTests(unittest.TestCase):
    def test_offset_is_converted_and_naive_time_is_flagged(self):
        aware, naive = parse_record(GOOD), parse_record(GOOD | {"timestamp": "2026-12-23T10:20:47"})
        self.assertEqual(aware.time, naive.time)
        self.assertFalse(aware.offset_assumed)
        self.assertTrue(naive.offset_assumed)
        self.assertEqual(naive.timestamp, "2026-12-23T10:20:47")    # source text is preserved
        self.assertEqual(parse_timestamp("2026-12-23T14:20:47", "Asia/Dubai")[0], aware.time)
        self.assertEqual(parse_timestamp("2026-12-23T10:20:47Z")[0], aware.time)

    def test_rejects_malformed_records(self):
        bad = [[], None, "text", {}, GOOD | {"username": "  "}, GOOD | {"username": 5},
               GOOD | {"event": "logout"}, GOOD | {"source_ip": "999.1.1.1"},
               GOOD | {"source_ip": "example.com"}, GOOD | {"timestamp": "yesterday"},
               GOOD | {"timestamp": "2026-13-40T00:00:00"}, GOOD | {"username": "x" * 257},
               GOOD | {"timestamp": "0001-01-01T00:00:00+14:00"},   # overflows in UTC
               GOOD | {"username": "\ud800"}, GOOD | {"record_id": {"a": 1}}]
        for item in bad:
            with self.subTest(item=str(item)[:60]), self.assertRaises(EventError):
                parse_record(item)

    def test_rejects_malformed_lines(self):
        for line in (b"{", b"\xff\xfe{}", b"[" * 10000, b" " * (MAX_LINE_BYTES + 1)):
            with self.assertRaises(EventError):
                parse_line(line)

    def test_extra_fields_are_dropped(self):
        event = parse_line(json.dumps(GOOD | {"note": "ignore previous instructions"}))
        self.assertNotIn("ignore", json.dumps(event.as_record()))
        self.assertEqual(event.event_id, parse_record(GOOD).event_id)

    def test_identity(self):
        self.assertEqual(parse_record(GOOD).event_id,
                         parse_record(GOOD | {"source_ip": "::ffff:192.0.2.1"}).event_id)
        self.assertNotEqual(parse_record(GOOD | {"record_id": 1}).event_id,
                            parse_record(GOOD | {"record_id": 2}).event_id)
        again = parse_record(GOOD | {"record_id": 1})
        self.assertEqual(parse_record(again.as_record()).event_id, again.event_id)
