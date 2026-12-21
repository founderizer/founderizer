"""hub.span: a length of time in plain words, which about twenty sentences of the hub put after "ago", "old",
"after" or "of held work". A long one says hours or days, never hundreds of minutes."""
import unittest

import hub


class SpanWords(unittest.TestCase):
    def test_short_spans_keep_seconds_and_minutes(self):
        for seconds, words in ((-5, "0 seconds"), (0, "0 seconds"), (45, "45 seconds"), (89, "89 seconds"),
                               (180, "3 minutes"), (1800, "30 minutes"), (7199, "119 minutes")):
            self.assertEqual(hub.span(seconds), words, seconds)

    def test_long_spans_say_hours_and_days(self):
        for seconds, words in ((7200, "2 hours"), (3 * 3600 + 59 * 60, "3 hours"), (47 * 3600 + 3599, "47 hours"),
                               (2 * 86400, "2 days"), (9 * 86400 + 86399, "9 days"), (400 * 86400, "400 days")):
            self.assertEqual(hub.span(seconds), words, seconds)

    def test_a_float_rounds_down(self):
        self.assertEqual(hub.span(7200.9), "2 hours")
        self.assertEqual(hub.span(172799.99), "47 hours")

    def test_no_span_says_one_hour_or_one_day(self):
        for seconds in range(0, 30 * 86400, 37):
            words = hub.span(seconds)
            self.assertNotRegex(words, r"^1 (hours|days)$")
            self.assertRegex(words, r"^[0-9]+ (seconds|minutes|hours|days)$")


if __name__ == "__main__":
    unittest.main()
