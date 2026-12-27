import copy
import unittest

from soc_harness.assessment import assess, relate
from soc_harness.config import DetectionConfig
from soc_harness.detection import OFF_HOURS, analyse
from soc_harness.events import SUCCESS
from soc_harness.verification import EvidenceError, verify
from tests.helpers import CONFIG, brute, event, record


def case(events, index=0):
    found = analyse(events, CONFIG)[index]
    return copy.deepcopy(found.alert), [e.as_record() for e in found.evidence]


class VerificationTests(unittest.TestCase):
    def reject(self, alert, evidence, message):
        with self.assertRaisesRegex(EvidenceError, message):
            verify(alert, evidence, CONFIG)

    def test_valid_evidence(self):
        facts = verify(*case(brute()), CONFIG)
        self.assertEqual((facts["failed_login_count"], facts["accounts"]), (5, ["alice"]))
        self.assertEqual(facts["trigger_evidence_id"], "E005")
        self.assertIn("does not establish malicious intent", facts["limitation"])

    def test_cross_incident_contamination_is_rejected(self):
        # Regression: svc_backup investigations also contained test_admin events.
        alert, evidence = case(brute())
        self.reject(alert, [record(1, user="mallory")] + evidence, "different account")
        self.reject(alert, [record(1, ip="192.0.2.77")] + evidence, "different source IP")

    def test_replayed_history_is_rejected(self):
        alert, evidence = case(brute())
        self.reject(alert, [record(-86400)] + evidence, "beyond the detection window")

    def test_trigger_must_be_present(self):
        alert, evidence = case(brute())
        self.reject(alert, evidence[:-1], "triggering event")
        other, _ = case(brute(5000))
        self.reject(other, evidence, "triggering event")

    def test_metadata_is_never_trusted(self):
        alert, evidence = case(brute())
        self.reject(alert | {"failed_attempts": 500}, evidence, "failed_attempts")
        self.reject(alert | {"time_window_minutes": 60}, evidence, "different detection window")
        self.reject({"type": "MADE_UP"}, evidence, "Unsupported")
        self.reject({"type": ["x"]}, evidence, "Unsupported")
        self.reject(alert, [], "empty")

    def test_duplicated_evidence_does_not_satisfy_a_threshold(self):
        alert = {"type": "POSSIBLE_BRUTE_FORCE", "username": "alice", "source_ip": "192.0.2.10"}
        self.reject(alert, [record(0)] * 5, "threshold not satisfied")

    def test_tampered_evidence_fails_its_event_id(self):
        alert, evidence = case(brute())
        evidence[0]["timestamp"] = "2026-12-23T10:00:01+00:00"
        self.reject(alert, evidence, "event ID")

    def test_invalid_records(self):
        alert, evidence = case(brute())
        for change in ({"source_ip": "not-an-ip"}, {"timestamp": "?"}, {"event": "x"}):
            self.reject(alert, [evidence[0] | change] + evidence[1:], "Invalid evidence record")

    def test_spray_and_distributed_metadata_must_match(self):
        alert, evidence = case([event(i, user=f"u{i}") for i in range(3)])
        self.reject(alert | {"accounts": ["u0", "u1", "victim"]}, evidence, "accounts")
        alert, evidence = case([event(i, ip=f"192.0.2.{i % 3}") for i in range(5)])
        self.reject(alert | {"source_ips": ["192.0.2.0"]}, evidence, "source_ips")

    def test_intermediate_success_resets(self):
        alert = {"type": "SUCCESS_AFTER_REPEATED_FAILURES", "username": "alice", "source_ip": "192.0.2.10"}
        good = [record(i) for i in range(3)] + [record(9, kind=SUCCESS)]
        self.assertEqual(verify(alert, good, CONFIG)["successful_login_count"], 1)
        self.reject(alert, good[:2] + [record(2, kind=SUCCESS)] + good[2:], "intermediate")

    def test_off_hours(self):
        alert = {"type": OFF_HOURS, "username": "alice", "source_ip": "192.0.2.10"}
        self.reject(alert, [record(0, kind=SUCCESS)], "within configured business hours")
        self.assertTrue(verify(alert, [record(12 * 3600, kind=SUCCESS)], CONFIG))

    def test_naive_timestamps_are_disclosed(self):
        alert = {"type": "POSSIBLE_BRUTE_FORCE", "username": "alice", "source_ip": "192.0.2.10"}
        evidence = [r | {"timestamp": r["timestamp"][:19]} for r in map(record, range(5))]
        facts = verify(alert, evidence, CONFIG)
        self.assertEqual(facts["offsets_assumed"], 5)
        self.assertEqual(assess(facts, CONFIG)["evidence_completeness"], "partial")


class AssessmentTests(unittest.TestCase):
    def test_severity_rules(self):
        success = verify(*case(brute(count=3) + [event(40, kind=SUCCESS)]), CONFIG)
        attempt = verify(*case(brute()), CONFIG)
        self.assertEqual(assess(success, CONFIG)["severity"], "high")
        self.assertEqual(assess(attempt, CONFIG)["severity"], "medium")
        self.assertEqual(assess(attempt, CONFIG, 50)["severity"], "high")

    def test_privilege_is_configured_not_guessed(self):
        facts = verify(*case(brute(user="administrator")), CONFIG)
        self.assertEqual(assess(facts, CONFIG)["severity"], "medium")
        configured = DetectionConfig(privileged_accounts=("administrator",))
        self.assertEqual(assess(facts, configured)["severity"], "high")

    def test_correlation(self):
        def view(events):
            return {"accounts": {e.username for e in events}, "source_ips": {e.source_ip for e in events},
                    "event_ids": {e.event_id for e in events},
                    "first": events[0].time.isoformat(), "last": events[-1].time.isoformat()}
        base = view(brute())
        shared = relate(base, view(brute(count=3) + [event(60, kind=SUCCESS)]), 30)
        self.assertEqual(shared["strength"], "strong")
        self.assertIn("same account", shared["reasons"])
        self.assertEqual(relate(base, view(brute(100, user="bob")), 30)["strength"], "weak")
        self.assertIsNone(relate(base, view(brute(100, user="bob", ip="198.51.100.1")), 30))
        self.assertIsNone(relate(base, view(brute(3 * 3600)), 30))
        self.assertIsNone(relate(base, base | {"first": None}, 30))
