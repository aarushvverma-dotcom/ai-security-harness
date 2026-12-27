import random
import unittest
from dataclasses import replace
from datetime import datetime, timezone

from soc_harness.detection import (BRUTE_FORCE, DISTRIBUTED, OFF_HOURS, SPRAYING,
                                   SUCCESS_AFTER_FAILURES, Detection, DetectionEngine,
                                   EpisodeUpdate, analyse)
from soc_harness.events import SUCCESS, parse_record
from soc_harness.verification import verify
from tests.helpers import CONFIG, brute, event


def kinds(events, config=CONFIG):
    return sorted(d.alert["type"] for d in analyse(events, config))


class RuleTests(unittest.TestCase):
    def test_brute_force_threshold(self):
        self.assertEqual(kinds(brute(count=4)), [])
        self.assertEqual(kinds(brute(count=5)), [BRUTE_FORCE])

    def test_window_boundary_is_inclusive(self):
        first_four = brute(count=4)
        self.assertEqual(kinds(first_four + [event(300)]), [BRUTE_FORCE])
        self.assertEqual(kinds(first_four + [event(301)]), [])

    def test_failures_are_not_pooled_across_accounts_or_sources(self):
        self.assertEqual(kinds([event(i, user=f"u{i % 2}") for i in range(8)]), [])
        self.assertEqual(kinds([event(i, ip=f"192.0.2.{i % 2}") for i in range(8)]), [])

    def test_password_spraying(self):
        self.assertEqual(kinds([event(i, user=f"u{i}") for i in range(2)]), [])
        found = analyse([event(i, user=f"u{i}") for i in range(3)], CONFIG)
        self.assertEqual([d.alert["type"] for d in found], [SPRAYING])
        self.assertEqual(found[0].alert["accounts"], ["u0", "u1", "u2"])
        self.assertEqual(kinds([event(i * 200, user=f"u{i}") for i in range(3)]), [])

    def test_distributed_needs_both_thresholds(self):
        def spread(count, ips):
            return [event(i, ip=f"192.0.2.{i % ips}") for i in range(count)]
        self.assertEqual(kinds(spread(5, 3)), [DISTRIBUTED])
        self.assertEqual(kinds(spread(4, 3)), [])
        self.assertNotIn(DISTRIBUTED, kinds(spread(8, 2)))

    def test_success_after_failures_and_reset(self):
        events = brute(count=3) + [event(40, kind=SUCCESS)]
        self.assertEqual(kinds(events), [SUCCESS_AFTER_FAILURES])
        self.assertEqual(kinds(events + [event(50, kind=SUCCESS)]), [SUCCESS_AFTER_FAILURES])
        self.assertEqual(kinds(brute(count=2) + [event(40, kind=SUCCESS)]), [])
        split = brute(count=2) + [event(25, kind=SUCCESS)] + brute(30, 2) + [event(60, kind=SUCCESS)]
        self.assertEqual(kinds(split), [])

    def test_success_must_match_account_and_source(self):
        self.assertEqual(kinds(brute(count=3) + [event(40, user="bob", kind=SUCCESS)]), [])
        self.assertEqual(kinds(brute(count=3) + [event(40, ip="192.0.2.99", kind=SUCCESS)]), [])

    def test_business_hours_boundaries(self):
        def login(stamp):
            return kinds([parse_record({"timestamp": stamp, "username": "a", "source_ip": "192.0.2.1",
                                        "event": SUCCESS})])
        self.assertEqual(login("2026-12-23T06:59:59+04:00"), [OFF_HOURS])
        self.assertEqual(login("2026-12-23T07:00:00+04:00"), [])
        self.assertEqual(login("2026-12-23T19:59:59+04:00"), [])
        self.assertEqual(login("2026-12-23T20:00:00+04:00"), [OFF_HOURS])
        self.assertEqual(login("2026-12-23T03:00:00Z"), [])         # 07:00 in Dubai


class EngineTests(unittest.TestCase):
    def test_duplicates_do_not_inflate_counts(self):
        engine = DetectionEngine(CONFIG)
        self.assertEqual([engine.process(event(0)) for _ in range(10)], [[]] * 10)

    def test_continuing_attack_is_one_episode(self):
        # Regression: fixed five-minute buckets split one attack into several incidents.
        engine = DetectionEngine(CONFIG)
        results = [r for e in brute(count=120) for r in engine.process(e)]
        self.assertEqual(sum(isinstance(r, Detection) for r in results), 1)
        self.assertEqual(sum(isinstance(r, EpisodeUpdate) for r in results), 115)

    def test_off_hours_logins_are_grouped_per_account_and_source(self):
        # Regression: a busy night opened one incident, and one AI task, per login.
        night = 12 * 3600
        events = [event(night + i * 1200, kind=SUCCESS) for i in range(9)]
        self.assertEqual(kinds(events), [OFF_HOURS])
        self.assertEqual(kinds(events + [event(night, user="bob", kind=SUCCESS),
                                         event(night + 9 * 1200 + 3601, kind=SUCCESS)]), [OFF_HOURS] * 3)

    def test_separate_attacks_are_separate_incidents(self):
        found = analyse(brute(0) + brute(1000), CONFIG)
        self.assertEqual(len({d.fingerprint for d in found}), 2)

    def test_unrelated_event_does_not_re_raise_an_alert(self):
        # Regression: every event used to re-run all rules on the whole window.
        engine = DetectionEngine(CONFIG)
        for e in brute():
            engine.process(e)
        self.assertEqual(engine.process(event(60, user="bob", ip="198.51.100.7")), [])

    def test_fingerprint_is_stable_and_independent_of_the_clock(self):
        self.assertEqual([d.fingerprint for d in analyse(brute(), CONFIG)],
                         [d.fingerprint for d in analyse(brute(), CONFIG)])

    def test_late_event_completes_the_pattern(self):
        engine = DetectionEngine(CONFIG)
        events = brute()
        for e in events[:2] + events[3:]:
            self.assertEqual(engine.process(e), [])
        found = engine.process(events[2])
        self.assertEqual(found[0].trigger, events[-1])

    def test_late_failure_completes_success_sequence(self):
        engine = DetectionEngine(CONFIG)
        for e in (event(0), event(10), event(40, kind=SUCCESS)):
            engine.process(e)
        self.assertEqual([d.alert["type"] for d in engine.process(event(20))], [SUCCESS_AFTER_FAILURES])

    def test_future_timestamp_does_not_disable_detection(self):
        engine = DetectionEngine(CONFIG)
        engine.process(event(10 ** 9))
        self.assertEqual(sum(len(engine.process(e)) for e in brute()), 1)

    def test_memory_is_bounded(self):
        engine = DetectionEngine(replace(CONFIG, max_tracked_events=50))
        for i in range(500):
            engine.process(event(i * 400, user=f"u{i}", ip=f"10.0.{i // 250}.{i % 250}"))
        self.assertEqual(len(engine), 50)
        self.assertLessEqual(len(engine._indexes), 150)

    def test_every_detection_passes_the_independent_verifier(self):
        """Engine and verifier are separate implementations; they must agree."""
        rng, total = random.Random(7), 0
        for _ in range(60):
            events = [event(rng.randrange(900), f"u{rng.randrange(4)}", f"192.0.2.{rng.randrange(4)}",
                            rng.choice(["login_failed"] * 4 + [SUCCESS])) for _ in range(80)]
            engine = DetectionEngine(CONFIG)
            for item in events:         # deliberately out of order
                for found in engine.process(item):
                    if isinstance(found, Detection):
                        verify(found.alert, [e.as_record() for e in found.evidence], CONFIG)
                        total += 1
        self.assertGreater(total, 100)
