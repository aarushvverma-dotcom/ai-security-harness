
import unittest

from datetime import datetime, timedelta, timezone

from report_engine import (
    build_verified_facts,
    generate_verified_report
)


BASE = datetime(
    2026, 12, 23, 10, 0,
    tzinfo=timezone.utc
)


def event(minutes, username, ip, event_type):

    timestamp = BASE + timedelta(minutes=minutes)

    return {
        "timestamp": timestamp.isoformat(),
        "username": username,
        "source_ip": ip,
        "event": event_type
    }


class ReportEngineTests(unittest.TestCase):

    def test_valid_brute_force(self):

        evidence = [
            event(i, "admin", "192.0.2.10", "login_failed")
            for i in range(5)
        ]

        alert = {
            "type": "POSSIBLE_BRUTE_FORCE",
            "username": "admin",
            "source_ip": "192.0.2.10"
        }

        facts = build_verified_facts(alert, evidence)

        self.assertEqual(facts["failed_login_count"], 5)

        self.assertEqual(len(facts["timeline"]), 5)

    def test_brute_force_outside_window_rejected(self):

        evidence = [
            event(i * 6, "admin", "192.0.2.10", "login_failed")
            for i in range(5)
        ]

        alert = {
            "type": "POSSIBLE_BRUTE_FORCE",
            "username": "admin",
            "source_ip": "192.0.2.10"
        }

        with self.assertRaises(ValueError):
            build_verified_facts(alert, evidence)

    def test_valid_password_spraying(self):

        evidence = [
            event(i, f"user{i}", "192.0.2.20", "login_failed")
            for i in range(3)
        ]

        alert = {
            "type": "POSSIBLE_PASSWORD_SPRAYING",
            "source_ip": "192.0.2.20"
        }

        facts = build_verified_facts(alert, evidence)

        self.assertEqual(len(facts["accounts"]), 3)

    def test_password_spraying_outside_window_rejected(self):

        evidence = [
            event(i * 6, f"user{i}", "192.0.2.20", "login_failed")
            for i in range(3)
        ]

        alert = {
            "type": "POSSIBLE_PASSWORD_SPRAYING",
            "source_ip": "192.0.2.20"
        }

        with self.assertRaises(ValueError):
            build_verified_facts(alert, evidence)

    def test_valid_distributed_brute_force(self):

        ips = [
            "192.0.2.30",
            "192.0.2.31",
            "192.0.2.32",
            "192.0.2.30",
            "192.0.2.31"
        ]

        evidence = [
            event(i, "backup", ip, "login_failed")
            for i, ip in enumerate(ips)
        ]

        alert = {
            "type": "POSSIBLE_DISTRIBUTED_BRUTE_FORCE",
            "username": "backup"
        }

        facts = build_verified_facts(alert, evidence)

        self.assertEqual(len(facts["source_ips"]), 3)

    def test_valid_success_after_failures(self):

        evidence = [
            event(i, "admin", "192.0.2.40", "login_failed")
            for i in range(3)
        ]

        evidence.append(
            event(3, "admin", "192.0.2.40", "login_success")
        )

        alert = {
            "type": "SUCCESS_AFTER_REPEATED_FAILURES",
            "username": "admin",
            "source_ip": "192.0.2.40"
        }

        facts = build_verified_facts(alert, evidence)

        self.assertEqual(facts["failed_login_count"], 3)

        self.assertEqual(facts["successful_login_count"], 1)

    def test_valid_off_hours_login(self):

        evidence = [
            {
                "timestamp": "2026-12-23T02:30:00+00:00",
                "username": "john",
                "source_ip": "192.0.2.50",
                "event": "login_success"
            }
        ]

        alert = {
            "type": "OFF_HOURS_SUCCESSFUL_LOGIN",
            "username": "john",
            "source_ip": "192.0.2.50",
            "timestamp": "2026-12-23T02:30:00+00:00",
            "business_timezone": "UTC"
        }

        facts = build_verified_facts(alert, evidence)

        self.assertEqual(facts["successful_login_count"], 1)

    def test_business_hours_login_rejected(self):

        evidence = [
            {
                "timestamp": "2026-12-23T10:00:00+00:00",
                "username": "john",
                "source_ip": "192.0.2.50",
                "event": "login_success"
            }
        ]

        alert = {
            "type": "OFF_HOURS_SUCCESSFUL_LOGIN",
            "username": "john",
            "source_ip": "192.0.2.50",
            "timestamp": "2026-12-23T10:00:00+00:00",
            "business_timezone": "UTC"
        }

        with self.assertRaises(ValueError):
            build_verified_facts(alert, evidence)

    def test_invalid_ip_rejected(self):

        evidence = [
            event(i, "admin", "not-an-ip", "login_failed")
            for i in range(5)
        ]

        alert = {
            "type": "POSSIBLE_BRUTE_FORCE",
            "username": "admin",
            "source_ip": "not-an-ip"
        }

        with self.assertRaises(ValueError):
            build_verified_facts(alert, evidence)

    def test_report_contains_evidence_references(self):

        evidence = [
            event(i, "admin", "192.0.2.10", "login_failed")
            for i in range(5)
        ]

        alert = {
            "type": "POSSIBLE_BRUTE_FORCE",
            "username": "admin",
            "source_ip": "192.0.2.10"
        }

        report, facts = generate_verified_report(
            alert,
            evidence
        )

        self.assertIn("[E001]", report)

        self.assertIn("[E005]", report)

        self.assertIn("does not prove", report)

        self.assertEqual(facts["event_count"], 5)


if __name__ == "__main__":

    unittest.main(verbosity=2)
