"""Maker unit tests for logparse (AC1)."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from logparse import parse_lines  # noqa: E402

GOOD = "2026-12-23T10:00:00 INFO started\n"


class TestLogParse(unittest.TestCase):
    def test_counts_per_level(self):
        s = parse_lines([GOOD,
                         "2026-12-23T10:00:01 ERROR boom\n",
                         "2026-12-23T10:00:02 WARN slow\n"])
        self.assertEqual(s["counts"]["INFO"], 1)
        self.assertEqual(s["counts"]["ERROR"], 1)
        self.assertEqual(s["malformed"], 0)

    def test_bad_format_quarantined_with_line_number(self):
        s = parse_lines([GOOD, "not a log line\n", GOOD])
        self.assertEqual(s["quarantine"],
                         [{"line": 2, "reason": "bad_format"}])
        self.assertEqual(s["valid"], 2)

    def test_bad_timestamp_quarantined(self):
        s = parse_lines(["2026-13-40T99:99:99 INFO x\n"])
        self.assertEqual(s["quarantine"][0]["reason"],
                         "bad_timestamp")

    def test_bad_level_quarantined(self):
        s = parse_lines(["2026-12-23T10:00:00 NOTICE x\n"])
        self.assertEqual(s["quarantine"][0]["reason"], "bad_level")

    def test_empty_lines_ignored_not_in_denominator(self):
        s = parse_lines(["\n", "   \n", GOOD, "junk\n"])
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["malformed_percent"], 50.0)

    def test_min_level_filters_not_malformed(self):
        s = parse_lines([GOOD,
                         "2026-12-23T10:00:01 DEBUG detail\n",
                         "2026-12-23T10:00:02 ERROR boom\n"],
                        min_level="WARN")
        self.assertEqual(s["filtered_out"], 2)
        self.assertEqual(s["counts"]["ERROR"], 1)
        self.assertEqual(s["malformed"], 0)

    def test_threshold_boundary_exactly_10_percent(self):
        lines = [GOOD] * 9 + ["junk\n"]
        self.assertEqual(parse_lines(lines)["malformed_percent"],
                         10.0)

    def test_streaming_generator_input(self):
        s = parse_lines(iter([GOOD, GOOD]))
        self.assertEqual(s["valid"], 2)

    def test_empty_input(self):
        s = parse_lines([])
        self.assertEqual((s["total"], s["malformed_percent"]),
                         (0, 0.0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
