import json
import sqlite3
import threading
from contextlib import closing

from soc_harness.detection import Detection, DetectionEngine, EpisodeUpdate, analyse
from soc_harness.storage import ConflictError, Store
from tests.helpers import CONFIG, GOOD, TempCase, brute, record

OLD_SCHEMA = """CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT,
 fingerprint TEXT UNIQUE NOT NULL, alert_type TEXT NOT NULL, severity TEXT NOT NULL, username TEXT,
 source_ip TEXT, alert_data TEXT NOT NULL, evidence TEXT NOT NULL, ai_report TEXT,
 status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL, investigated_at TEXT {extra})"""
V3_COLUMNS = (", investigation_status TEXT NOT NULL DEFAULT 'pending', investigation_error TEXT, "
              "investigation_attempts INTEGER NOT NULL DEFAULT 0, "
              "report_version TEXT NOT NULL DEFAULT 'legacy'")
ALERT = {"type": "POSSIBLE_BRUTE_FORCE", "username": "alice", "source_ip": "192.0.2.10"}
DONE = dict(interpretation=GOOD, sources=[], markdown="# report", model="m", metrics={})


class MigrationTests(TempCase):
    def old_database(self, extra, rows):
        with closing(sqlite3.connect(self.settings.database)) as db, db:
            db.execute(OLD_SCHEMA.format(extra=extra))
            for i, row in enumerate(rows):
                row = {"fingerprint": f"f{i}", "alert_type": ALERT["type"], "severity": "unclassified",
                       "alert_data": json.dumps(ALERT), "created_at": "2026-12-23T10:00:00+00:00",
                       "evidence": json.dumps([record(n) for n in range(5)])} | row
                db.execute(f"INSERT INTO incidents ({','.join(row)}) VALUES ({','.join('?' * len(row))})",
                           tuple(row.values()))

    def test_v3_states_and_reports_survive_repeated_opening(self):
        # Regression: opening the viewer reset failed investigations to pending.
        self.old_database(V3_COLUMNS, [
            {"ai_report": "old text", "investigation_status": "completed", "report_version": "v2"},
            {"investigation_status": "failed", "investigation_error": "boom", "investigation_attempts": 4,
             "report_version": "pending"},
            {"evidence": json.dumps([record(-9999)] + [record(n) for n in range(5)]),
             "ai_report": "contaminated", "investigation_status": "completed"}])
        for _ in range(3):
            store = self.store()
        first, failed, dirty = store.get(1), store.get(2), store.get(3)
        self.assertEqual((first["ai_report"], first["report_version"]), ("old text", "v2"))
        self.assertEqual([r["report_version"] for r in first["revisions"]], ["v2"])
        self.assertEqual((failed["investigation_status"], failed["investigation_error"],
                          failed["investigation_attempts"]), ("failed", "boom", 4))
        self.assertIsNone(dirty["facts"])
        self.assertEqual(dirty["related"], [])
        with self.assertRaises(ConflictError):
            store.request_investigation(3, "me")
        self.assertEqual(len(list(self.folder.glob("t.pre-v4-*.db"))), 1)

    def test_oldest_schema(self):
        self.old_database("", [{"ai_report": "r"}, {}])
        store = self.store()
        self.assertEqual(store.get(1)["investigation_status"], "completed")
        self.assertEqual(store.get(2)["investigation_status"], "pending")

    def test_reprocessing_keeps_the_original_report(self):
        self.old_database(V3_COLUMNS, [{"ai_report": "old", "investigation_status": "completed",
                                        "report_version": "v2"}])
        store = self.store()
        store.request_investigation(1, "me")
        store.complete(store.claim("w", 60), "w", **DONE)
        got = store.get(1)
        self.assertEqual([(r["revision"], r["report_version"]) for r in got["revisions"]],
                         [(2, "v4"), (1, "v2")])
        self.assertEqual((got["report_version"], got["revisions"][1]["markdown"]), ("v4", "old"))
        self.assertEqual(got["severity"], "medium")

    def test_newer_schema_is_refused(self):
        with closing(sqlite3.connect(self.settings.database)) as db:
            db.execute("PRAGMA user_version = 99")
        with self.assertRaises(RuntimeError):
            self.store()


class StoreTests(TempCase):
    def setUp(self):
        super().setUp()
        self.db = self.store()

    def add(self, **options):
        return self.db.ingest([], analyse(brute(**options), CONFIG), [], None)[0]

    def test_duplicate_incident_is_ignored(self):
        self.add()
        self.assertEqual(self.db.ingest([], analyse(brute(), CONFIG), [], None), [])
        self.assertEqual(self.db.summary()["total"], 1)

    def test_batch_is_atomic(self):
        found = analyse(brute(), CONFIG)[0]
        broken = Detection("x", found.alert | {"failed_attempts": 99}, found.evidence)
        with self.assertRaises(ValueError):
            self.db.ingest(found.evidence, [found, broken], [], {"source": "s", "offset": 9,
                                                                "head_hash": "", "head_length": 0})
        self.assertEqual((self.db.summary()["total"], self.db.summary()["events"]), (0, 0))
        self.assertIsNone(self.db.checkpoint("s"))

    def test_episode_growth_escalates_but_respects_the_analyst(self):
        for analyst in (False, True):
            engine, user = DetectionEngine(CONFIG), f"user{analyst}"
            events = brute(count=30, user=user)
            results = [r for e in events for r in engine.process(e)]
            found = [r for r in results if isinstance(r, Detection)]
            number = self.db.ingest(events[:5], found, [], None)[0]
            if analyst:
                self.db.set_severity(number, "low", "me")
            updates = [r for r in results if isinstance(r, EpisodeUpdate)]
            for _ in range(2):          # replaying the same batch changes nothing
                self.db.ingest(events[5:], [], updates, None)
            got = self.db.get(number)
            self.assertEqual((got["episode_events"], got["severity"]), (30, "low" if analyst else "high"))
            self.assertEqual(len(got["evidence"]), 5)

    def test_evidence_audit_and_revisions_are_immutable(self):
        number = self.add()
        self.db.complete(self.db.claim("w", 60), "w", **DONE)
        for sql in ("UPDATE incidents SET evidence = '[]'", "UPDATE audit_log SET actor = 'x'",
                    "DELETE FROM audit_log", "DELETE FROM report_revisions",
                    "UPDATE report_revisions SET markdown = ''"):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.IntegrityError):
                with self.db.connect(write=True) as db:
                    db.execute(sql)
        self.assertEqual(len(self.db.get(number)["evidence"]), 5)

    def test_concurrent_claims_are_exclusive(self):
        for i in range(12):
            self.add(user=f"u{i}", start=i)
        claimed, barrier = [], threading.Barrier(6)

        def work(name):
            store = Store(self.settings.database, CONFIG)
            barrier.wait()
            while task := store.claim(name, 60):
                claimed.append(task["id"])
        threads = [threading.Thread(target=work, args=(f"w{i}",)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(claimed), list(range(1, 13)))

    def test_severe_incidents_are_investigated_first(self):
        for i, severity in enumerate(("low", "high", "medium", "high")):
            self.db.set_severity(self.add(user=f"u{i}", start=i), severity, "me")
        self.assertEqual([self.db.claim("w", 60)["id"] for _ in range(4)], [2, 4, 3, 1])

    def test_lost_lease_cannot_write(self):
        number = self.add()
        task = self.db.claim("old", 60)
        self.assertEqual(self.db.recover_stale(3), 0)       # lease still valid
        self.clock.advance(61)
        self.assertEqual(self.db.recover_stale(3), 1)
        again = self.db.claim("new", 60)
        self.assertIsNone(self.db.complete(task, "old", **DONE))
        self.assertFalse(self.db.fail(task, "old", "x", "late", None))
        self.assertEqual(self.db.complete(again, "new", **DONE), 1)
        self.assertEqual([h["outcome"] for h in self.db.get(number)["history"]], ["completed", "interrupted"])

    def test_crash_loop_stops_at_the_limit(self):
        number = self.add()
        for _ in range(3):
            self.assertIsNotNone(self.db.claim("w", 1))
            self.clock.advance(5)
            self.db.recover_stale(3)
        self.assertEqual(self.db.get(number)["investigation_status"], "failed")
        self.assertIsNone(self.db.claim("w", 1))

    def test_backoff_is_respected(self):
        self.add()
        self.db.fail(self.db.claim("w", 60), "w", "output", "bad", 30)
        self.assertIsNone(self.db.claim("w", 60))
        self.clock.advance(31)
        self.assertIsNotNone(self.db.claim("w", 60))

    def test_status_workflow_and_audit(self):
        number = self.add()
        self.db.set_status(number, "investigating", "ana")
        self.db.set_status(number, "false_positive", "ana", "backup job")
        with self.assertRaises(ConflictError):
            self.db.set_status(number, "resolved", "ana")
        self.db.set_status(number, "open", "ana")
        self.db.add_note(number, " checked ", "ana")
        for bad in ("", "  ", "x" * 5000):
            with self.assertRaises(ValueError):
                self.db.add_note(number, bad, "ana")
        with self.assertRaises(ValueError):
            self.db.set_severity(number, "apocalyptic", "ana")
        with self.assertRaises(KeyError):
            self.db.set_status(999, "open", "ana")
        actions = [a["action"] for a in self.db.get(number)["audit"]]
        self.assertEqual(actions, ["note_added"] + ["status_changed"] * 3 + ["incident_created"])

    def test_search_treats_input_as_data(self):
        self.add(user="a_b%")
        self.add(user="axb", start=1)
        self.assertEqual(self.db.search(text="a_b%")[1], 1)
        self.assertEqual(self.db.search(text="' OR 1=1 --")[1], 0)
        self.assertEqual(self.db.search(sort="id; DROP TABLE incidents")[1], 2)
        self.assertEqual(self.db.search(severity="medium", alert_type="POSSIBLE_BRUTE_FORCE", status="open")[1], 2)
        self.assertEqual(self.db.search(since="2027-01-01")[1], 0)

    def test_read_only_store_cannot_write(self):
        self.add()
        reader = self.store(read_only=True)
        self.assertEqual(reader.summary()["total"], 1)
        with self.assertRaises(sqlite3.OperationalError):
            reader.set_severity(1, "low", "x")

    def test_component_staleness(self):
        self.db.heartbeat("monitor", "watching")
        self.assertEqual(self.db.components()["monitor"]["state"], "watching")
        self.clock.advance(60)
        self.assertEqual(self.db.components()["monitor"]["state"], "not responding")
