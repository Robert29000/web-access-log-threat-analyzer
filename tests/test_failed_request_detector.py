"""Run with: python -m unittest tests.test_failed_request_detector -v"""

import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from failed_request_detector import Incident, detect
from models import HTTPMethod, Log


BASE_TIME = datetime(2026, 11, 2, 10, 0, tzinfo=timezone.utc)


def make_log(seconds=0, *, ip="203.0.113.7", status=404, path="/missing"):
    return Log(
        ip=ip,
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        method=HTTPMethod.GET,
        path=path,
        status=status,
        size=100,
        referer=None,
        user_agent="test",
    )


class FailedRequestDetectorTests(unittest.TestCase):
    def test_empty_input(self):
        self.assertEqual(detect([]), [])

    def test_nine_failures_do_not_qualify(self):
        logs = [make_log(i) for i in range(9)]
        logs += [make_log(i, status=200) for i in range(100)]
        self.assertEqual(detect(logs), [])

    def test_sensitive_visits_alone_do_not_qualify(self):
        self.assertEqual(detect([make_log(path="/admin")]), [])
        self.assertEqual(detect([
            make_log(i, status=200, path="/.env") for i in range(20)
        ]), [])

    def test_failures_from_different_ips_are_not_combined(self):
        logs = [make_log(i, ip=ip) for ip in ("203.0.113.1", "203.0.113.2")
                for i in range(5)]
        self.assertEqual(detect(logs), [])

    def test_all_4xx_and_5xx_statuses_count(self):
        statuses = [400, 401, 403, 404, 409, 429, 500, 502, 503, 599]
        incidents = detect([make_log(i, status=status)
                            for i, status in enumerate(statuses)])
        self.assertEqual(len(incidents), 1)
        self.assertIsInstance(incidents[0], Incident)
        self.assertEqual(len(incidents[0].requests), 10)
        self.assertTrue(incidents[0].reasons[0].startswith("10 failed requests"))

    def test_other_status_classes_do_not_count(self):
        logs = [make_log(i) for i in range(9)]
        logs += [make_log(5, status=status) for status in (100, 200, 302, 399, 600)]
        self.assertEqual(detect(logs), [])

    def test_window_slides_across_clock_boundaries(self):
        # Six failures at 10:07-10:09 and five at 10:11-10:14.
        seconds = [420, 440, 460, 480, 500, 540, 660, 700, 740, 780, 840]
        incidents = detect([make_log(second) for second in seconds])
        self.assertEqual(len(incidents), 1)
        self.assertEqual(len(incidents[0].requests), 11)
        self.assertEqual(incidents[0].start_time, BASE_TIME + timedelta(minutes=7))
        self.assertEqual(incidents[0].end_time, BASE_TIME + timedelta(minutes=14))

    def test_exact_window_boundary_is_inclusive(self):
        logs = [make_log(i * 60) for i in range(9)] + [make_log(600)]
        self.assertEqual(len(detect(logs)), 1)

    def test_request_just_outside_window_does_not_count(self):
        logs = [make_log(i * 60) for i in range(9)] + [make_log(600.000001)]
        self.assertEqual(detect(logs), [])

    def test_custom_window_in_minutes(self):
        logs = [make_log(i * 40) for i in range(10)]
        self.assertEqual(len(detect(logs)), 1)
        self.assertEqual(detect(logs, window=5), [])

        logs = [make_log(i * 90) for i in range(10)]
        self.assertEqual(detect(logs), [])
        self.assertEqual(len(detect(logs, window=20)), 1)

    def test_sparse_failures_do_not_qualify_by_total_count(self):
        self.assertEqual(detect([make_log(i * 120) for i in range(20)]), [])

    def test_overlapping_windows_form_one_incident(self):
        logs = [make_log(i * 30) for i in range(30)]
        incidents = detect(logs)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].requests, logs)
        self.assertGreater(incidents[0].end_time - incidents[0].start_time,
                           timedelta(minutes=10))

    def test_separate_bursts_from_same_ip_stay_separate(self):
        logs = [make_log(i) for i in range(10)]
        logs += [make_log(1800 + i) for i in range(10)]
        incidents = detect(logs)
        self.assertEqual(len(incidents), 2)
        self.assertEqual(incidents[0].requests, logs[:10])
        self.assertEqual(incidents[1].requests, logs[10:])

    def test_short_gap_without_overlapping_qualifying_ranges_stays_separate(self):
        logs = [make_log(i) for i in range(10)]
        logs += [make_log(608 + i) for i in range(10)]
        self.assertEqual(len(detect(logs)), 2)

    def test_unqualified_tails_and_successful_traffic_do_not_extend_burst(self):
        burst = [make_log(i) for i in range(10)]
        logs = [make_log(-1000)] + burst + [make_log(1000)]
        logs += [make_log(i, status=200) for i in range(10, 1200, 20)]
        incidents = detect(logs)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].requests, burst)

    def test_context_and_reasons_stay_with_flagged_ip_and_time_range(self):
        failures = [make_log(i) for i in range(10)]
        context = [make_log(0, status=200, path="/.env"),
                   make_log(9, status=302, path="/about")]
        logs = [context[0]] + failures + [context[1]]
        logs += [make_log(5, ip="203.0.113.8", status=200, path="/admin"),
                 make_log(-1, status=200, path="/backup.zip")]
        incident, = detect(logs)
        self.assertEqual(len(incident.requests), 12)
        self.assertIn(context[0], incident.requests)
        self.assertIn(context[1], incident.requests)
        self.assertEqual(incident.reasons, [
            "10 failed requests (404 x10)",
            "sensitive paths: /.env",
        ])

    def test_reason_checker_adds_brute_force_explanation(self):
        logs = [make_log(i, status=401, path="/login") for i in range(10)]
        incident, = detect(logs)
        self.assertIn("login brute-force: 10 failed attempts on /login",
                      incident.reasons)

    def test_unsorted_input_is_preserved_and_results_are_chronological(self):
        logs = [make_log(1800 + i, ip="203.0.113.3") for i in range(10)]
        logs += [make_log(i, ip=ip) for ip in ("203.0.113.2", "203.0.113.1")
                 for i in range(10)]
        logs.reverse()
        original = logs.copy()
        incidents = detect(logs)
        self.assertEqual(logs, original)
        self.assertEqual([incident.ip for incident in incidents],
                         ["203.0.113.1", "203.0.113.2", "203.0.113.3"])
        for incident in incidents:
            self.assertEqual(incident.requests,
                             sorted(incident.requests, key=lambda log: log.timestamp))

    def test_timezone_offsets_and_midnight_are_handled(self):
        start = datetime(2026, 11, 2, 23, 55, tzinfo=timezone.utc)
        logs = [replace(make_log(), timestamp=start + timedelta(minutes=i))
                for i in range(10)]
        logs[-1] = replace(logs[-1], timestamp=logs[-1].timestamp.astimezone(
            timezone(timedelta(hours=4))))
        incident, = detect(list(reversed(logs)))
        self.assertEqual(incident.start_time, start)
        self.assertEqual(incident.end_time, start + timedelta(minutes=9))

    def test_naive_timestamps_are_supported(self):
        logs = [replace(make_log(i), timestamp=make_log(i).timestamp.replace(tzinfo=None))
                for i in range(10)]
        self.assertEqual(len(detect(logs)), 1)

    def test_window_must_be_a_positive_integer(self):
        for window in (0, -1, True, None, 10.5, "10"):
            with self.subTest(window=window):
                with self.assertRaisesRegex(ValueError, "positive integer"):
                    detect([], window=window)


if __name__ == "__main__":
    unittest.main()
