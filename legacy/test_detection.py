
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import log_analyzer


BASE_TIME = datetime(
    2026, 12, 23, 10, 0, 0,
    tzinfo=timezone.utc
)


def make_event(minutes, username, ip, event_type):

    timestamp = BASE_TIME + timedelta(
        minutes=minutes
    )

    return {
        "timestamp": timestamp.isoformat(),
        "parsed_time": timestamp,
        "username": username,
        "source_ip": ip,
        "event": event_type
    }


class DetectionTests(unittest.TestCase):

    def test_brute_force(self):

        events = [
            make_event(i, "admin", "192.0.2.10", "login_failed")
            for i in range(5)
        ]

        alerts = log_analyzer.detect_brute_force(events)

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["type"],
            "POSSIBLE_BRUTE_FORCE"
        )

    def test_password_spraying(self):

        events = [
            make_event(
                i,
                f"user{i}",
                "192.0.2.20",
                "login_failed"
            )
            for i in range(3)
        ]

        alerts = log_analyzer.detect_password_spraying(events)

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["type"],
            "POSSIBLE_PASSWORD_SPRAYING"
        )

    def test_distributed_brute_force(self):

        ips = [
            "192.0.2.30",
            "192.0.2.31",
            "192.0.2.32",
            "192.0.2.30",
            "192.0.2.31"
        ]

        events = [
            make_event(
                i,
                "backup_admin",
                ip,
                "login_failed"
            )
            for i, ip in enumerate(ips)
        ]

        alerts = log_analyzer.detect_distributed_brute_force(
            events
        )

        self.assertEqual(len(alerts), 1)

    def test_success_after_failures(self):

        events = [
            make_event(
                i,
                "admin",
                "192.0.2.40",
                "login_failed"
            )
            for i in range(3)
        ]

        events.append(
            make_event(
                3,
                "admin",
                "192.0.2.40",
                "login_success"
            )
        )

        alerts = log_analyzer.detect_success_after_failures(
            events
        )

        self.assertEqual(len(alerts), 1)

    def test_success_resets_failure_sequence(self):

        events = [
            make_event(
                i,
                "admin",
                "192.0.2.40",
                "login_failed"
            )
            for i in range(3)
        ]

        events.append(
            make_event(
                3,
                "admin",
                "192.0.2.40",
                "login_success"
            )
        )

        events.append(
            make_event(
                4,
                "admin",
                "192.0.2.40",
                "login_success"
            )
        )

        alerts = log_analyzer.detect_success_after_failures(
            events
        )

        self.assertEqual(len(alerts), 1)

    def test_off_hours_login(self):

        event = make_event(
            0,
            "john",
            "192.0.2.50",
            "login_success"
        )

        event["timestamp"] = "2026-12-23T02:30:00+00:00"

        event["parsed_time"] = datetime.fromisoformat(
            event["timestamp"]
        )

        with patch.object(
            log_analyzer,
            "BUSINESS_TIMEZONE",
            "UTC"
        ):

            alerts = log_analyzer.detect_off_hours_logins(
                [event]
            )

        self.assertEqual(len(alerts), 1)

    def test_normal_business_hours(self):

        event = make_event(
            0,
            "john",
            "192.0.2.50",
            "login_success"
        )

        event["timestamp"] = "2026-12-23T07:00:00+00:00"

        event["parsed_time"] = datetime.fromisoformat(
            event["timestamp"]
        )

        with patch.object(
            log_analyzer,
            "BUSINESS_TIMEZONE",
            "UTC"
        ):

            alerts = log_analyzer.detect_off_hours_logins(
                [event]
            )

        self.assertEqual(len(alerts), 0)

    def test_two_failed_logins_are_not_brute_force(self):

        events = [
            make_event(
                i,
                "admin",
                "192.0.2.60",
                "login_failed"
            )
            for i in range(2)
        ]

        alerts = log_analyzer.detect_brute_force(events)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":

    unittest.main(verbosity=2)
