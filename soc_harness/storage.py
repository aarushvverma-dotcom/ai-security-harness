"""SQLite persistence: incidents, durable investigation queue, history, audit.

Invariants
  * Opening the database never changes an incident's investigation state.
  * Evidence and report revisions are append-only.
  * State transitions are single guarded UPDATEs inside a transaction.
  * A worker may only finish a task whose lease it still owns.
"""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import REPORT_VERSION
from .assessment import SEVERITIES, assess, relate
from .config import DetectionConfig
from .detection import BRUTE_FORCE, DISTRIBUTED, SPRAYING, Detection
from .verification import EvidenceError, verify

SCHEMA_VERSION = 4
STATUSES = ("open", "investigating", "resolved", "false_positive")
TRANSITIONS = {
    "open": ("investigating", "resolved", "false_positive"),
    "investigating": ("open", "resolved", "false_positive"),
    "resolved": ("open",),
    "false_positive": ("open",),
}
INVESTIGATION_STATUSES = ("pending", "running", "completed", "failed")
MAX_NOTE = 4000
MAX_STORED_EVENTS = 100_000      # evidence is copied into incidents, so pruning is safe

BASE_TABLE = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT UNIQUE NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'unclassified',
    username TEXT, source_ip TEXT,
    alert_data TEXT NOT NULL, evidence TEXT NOT NULL,
    ai_report TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL, investigated_at TEXT
)"""

NEW_COLUMNS = {
    "investigation_status": "TEXT NOT NULL DEFAULT 'pending'",
    "investigation_error": "TEXT",
    "investigation_attempts": "INTEGER NOT NULL DEFAULT 0",
    "report_version": "TEXT NOT NULL DEFAULT 'legacy'",
    "error_kind": "TEXT",
    "auto_attempts": "INTEGER NOT NULL DEFAULT 0",
    "next_attempt_at": "TEXT",
    "lease_owner": "TEXT",
    "lease_expires_at": "TEXT",
    "severity_source": "TEXT",
    "assessment": "TEXT",
    "trigger_event_id": "TEXT",
    "first_event_at": "TEXT",
    "last_event_at": "TEXT",
    "episode_events": "INTEGER",
    "acknowledged_at": "TEXT",
}

SUPPORT_TABLES = """
CREATE TABLE IF NOT EXISTS report_revisions (
    id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id),
    revision INTEGER NOT NULL, report_version TEXT NOT NULL, created_at TEXT NOT NULL,
    model TEXT, interpretation TEXT, sources TEXT, metrics TEXT, markdown TEXT NOT NULL,
    UNIQUE (incident_id, revision));
CREATE TABLE IF NOT EXISTS investigation_history (
    id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id),
    attempt INTEGER NOT NULL, worker TEXT, started_at TEXT NOT NULL, finished_at TEXT,
    outcome TEXT NOT NULL, error_kind TEXT, error TEXT, metrics TEXT);
CREATE INDEX IF NOT EXISTS idx_history_incident ON investigation_history(incident_id);
CREATE TABLE IF NOT EXISTS analyst_notes (
    id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id),
    author TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_notes_incident ON analyst_notes(incident_id);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY, incident_id INTEGER, actor TEXT NOT NULL,
    action TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_log(incident_id);
CREATE TABLE IF NOT EXISTS auth_events (
    seq INTEGER PRIMARY KEY, event_id TEXT UNIQUE NOT NULL, time_utc TEXT NOT NULL,
    timestamp_source TEXT NOT NULL, offset_assumed INTEGER NOT NULL,
    username TEXT NOT NULL, source_ip TEXT NOT NULL, event TEXT NOT NULL,
    ingested_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_events_time ON auth_events(time_utc);
CREATE TABLE IF NOT EXISTS ingest_state (
    source TEXT PRIMARY KEY, offset INTEGER NOT NULL, head_hash TEXT NOT NULL,
    head_length INTEGER NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS components (
    name TEXT PRIMARY KEY, state TEXT NOT NULL, detail TEXT NOT NULL,
    pid INTEGER, updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_incidents_investigation ON incidents(investigation_status);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);
CREATE INDEX IF NOT EXISTS idx_incidents_first ON incidents(first_event_at);
CREATE TRIGGER IF NOT EXISTS evidence_is_immutable
    BEFORE UPDATE OF evidence, alert_data, fingerprint ON incidents
    BEGIN SELECT RAISE(ABORT, 'incident evidence is immutable'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS revision_no_update BEFORE UPDATE ON report_revisions
    BEGIN SELECT RAISE(ABORT, 'report revisions are append-only'); END;
CREATE TRIGGER IF NOT EXISTS revision_no_delete BEFORE DELETE ON report_revisions
    BEGIN SELECT RAISE(ABORT, 'report revisions are append-only'); END;
"""


class ConflictError(RuntimeError):
    """The requested change is not valid for the incident's current state."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(when: datetime) -> str:
    # Fixed width, so that string comparison in SQL is chronological.
    return when.astimezone(timezone.utc).isoformat(timespec="microseconds")


class Store:
    def __init__(self, path: Path, detection: DetectionConfig, clock=utc_now,
                 read_only: bool = False, correlation_minutes: int = 30):
        self.path = Path(path)
        self.detection = detection
        self.clock = clock
        self.read_only = read_only
        self.correlation_minutes = correlation_minutes
        if read_only:
            if not self.path.exists():
                raise FileNotFoundError(f"No incident database at {self.path}")
            with self.connect() as db:
                if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                    raise RuntimeError("Database needs migration: run 'python -m soc_harness migrate'")
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._migrate()

    # -- connections -----------------------------------------------------
    @contextmanager
    def connect(self, write: bool = False):
        """One short-lived connection per operation; always closed."""
        if self.read_only:
            db = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True, timeout=30)
        else:
            db = sqlite3.connect(self.path, timeout=30)
        try:
            db.isolation_level = None
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA synchronous = NORMAL")
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            if db.in_transaction:
                db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def _migrate(self):
        with self.connect() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise RuntimeError(f"Database schema {version} is newer than this program supports")
            if version == SCHEMA_VERSION:
                return
            has_data = db.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'incidents'").fetchone()[0]
        if has_data:
            self.backup(self.path.with_name(
                f"{self.path.stem}.pre-v{SCHEMA_VERSION}-{self.clock():%Y%m%dT%H%M%S%f}.db"))
        with self.connect() as db:
            db.execute("PRAGMA journal_mode = WAL")
        with self.connect(write=True) as db:
            if db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION:
                return          # another process migrated first
            db.execute(BASE_TABLE)
            present = {row["name"] for row in db.execute("PRAGMA table_info(incidents)")}
            had_status = "investigation_status" in present
            for name, definition in NEW_COLUMNS.items():
                if name not in present:
                    db.execute(f"ALTER TABLE incidents ADD COLUMN {name} {definition}")
            for statement in _statements(SUPPORT_TABLES):
                db.execute(statement)
            if not had_status:
                # Only rows that predate the column: a report means it completed.
                db.execute("UPDATE incidents SET investigation_status = 'completed' "
                           "WHERE TRIM(COALESCE(ai_report, '')) != ''")
            self._backfill(db)
            db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _backfill(self, db):
        """Fill new columns for old rows. Existing values are left untouched."""
        for row in db.execute("SELECT * FROM incidents ORDER BY id").fetchall():
            if (row["ai_report"] or "").strip():
                # Historical wording is kept verbatim, under its original version label.
                db.execute("INSERT INTO report_revisions (incident_id, revision, report_version, "
                           "created_at, markdown) VALUES (?, 1, ?, ?, ?)",
                           (row["id"], row["report_version"],
                            row["investigated_at"] or row["created_at"], row["ai_report"]))
            try:
                facts = verify(json.loads(row["alert_data"]), json.loads(row["evidence"]),
                               self.detection)
            except (EvidenceError, ValueError):
                continue        # unverifiable: no time range, so it is never correlated
            db.execute("UPDATE incidents SET first_event_at = ?, last_event_at = ?, "
                       "episode_events = ?, trigger_event_id = ? WHERE id = ?",
                       (facts["first_event_utc"], facts["last_event_utc"], facts["event_count"],
                        facts["timeline"][-1]["event_id"], row["id"]))
        if db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]:
            self._audit(db, None, "system", "schema_migrated", {"to": SCHEMA_VERSION})

    def backup(self, target: Path) -> Path:
        with self.connect() as db:
            copy = sqlite3.connect(target)
            try:
                db.backup(copy)
            finally:
                copy.close()
        return target

    def _audit(self, db, incident_id, actor, action, detail=None):
        db.execute("INSERT INTO audit_log (incident_id, actor, action, detail, created_at) "
                   "VALUES (?, ?, ?, ?, ?)",
                   (incident_id, actor, action, json.dumps(detail or {}), _iso(self.clock())))

    # -- ingestion -------------------------------------------------------
    def ingest(self, events, detections, updates, checkpoint: dict | None):
        """Persist one batch atomically, together with the log position."""
        now = _iso(self.clock())
        created = []
        with self.connect(write=True) as db:
            fresh = {e.event_id for e in events if db.execute(
                "INSERT OR IGNORE INTO auth_events (event_id, time_utc, timestamp_source, "
                "offset_assumed, username, source_ip, event, ingested_at) VALUES (?,?,?,?,?,?,?,?)",
                (e.event_id, _iso(e.time), e.timestamp, e.offset_assumed, e.username,
                 e.source_ip, e.event, now)).rowcount == 1}
            db.execute("DELETE FROM auth_events WHERE seq <= "
                       "(SELECT MAX(seq) FROM auth_events) - ?", (MAX_STORED_EVENTS,))
            for detection in detections:
                incident_id = self._insert_incident(db, detection, now)
                if incident_id:
                    created.append(incident_id)
            for update in updates:
                if update.event.event_id in fresh:      # replayed input changes nothing
                    self._extend_episode(db, update)
            if checkpoint:
                db.execute("INSERT INTO ingest_state VALUES (:source, :offset, :head_hash, "
                           ":head_length, :now) ON CONFLICT(source) DO UPDATE SET "
                           "offset = :offset, head_hash = :head_hash, head_length = :head_length, "
                           "updated_at = :now", {**checkpoint, "now": now})
        return created

    def _insert_incident(self, db, detection: Detection, now: str) -> int | None:
        evidence = [event.as_record() for event in detection.evidence]
        facts = verify(detection.alert, evidence, self.detection)
        assessment = assess(facts, self.detection)
        cursor = db.execute(
            "INSERT OR IGNORE INTO incidents (fingerprint, alert_type, severity, severity_source, "
            "assessment, username, source_ip, alert_data, evidence, status, created_at, "
            "investigation_status, report_version, trigger_event_id, first_event_at, "
            "last_event_at, episode_events) "
            "VALUES (?,?,?,'rule',?,?,?,?,?,'open',?,'pending','none',?,?,?,?)",
            (detection.fingerprint, detection.alert["type"], assessment["severity"],
             json.dumps(assessment), ", ".join(facts["accounts"]), ", ".join(facts["source_ips"]),
             json.dumps(detection.alert), json.dumps(evidence), now, detection.trigger.event_id,
             facts["first_event_utc"], facts["last_event_utc"], facts["event_count"]))
        if cursor.rowcount != 1:
            return None
        self._audit(db, cursor.lastrowid, "detector", "incident_created",
                    {"severity": assessment["severity"]})
        return cursor.lastrowid

    def _extend_episode(self, db, update):
        row = db.execute("SELECT * FROM incidents WHERE fingerprint = ?",
                         (update.fingerprint,)).fetchone()
        if row is None or row["episode_events"] is None:
            return
        when = update.event.time.isoformat()
        count = row["episode_events"] + 1
        fields = {"episode_events": count, "first_event_at": min(row["first_event_at"], when),
                  "last_event_at": max(row["last_event_at"], when)}
        if row["severity_source"] == "rule":
            facts = verify(json.loads(row["alert_data"]), json.loads(row["evidence"]), self.detection)
            assessment = assess(facts, self.detection, count)
            fields |= {"assessment": json.dumps(assessment), "severity": assessment["severity"]}
            if assessment["severity"] != row["severity"]:
                self._audit(db, row["id"], "detector", "severity_changed",
                            {"from": row["severity"], "to": assessment["severity"],
                             "reason": f"episode grew to {count} events"})
        db.execute(f"UPDATE incidents SET {', '.join(f'{name} = :{name}' for name in fields)} "
                   "WHERE id = :id", {**fields, "id": row["id"]})

    def checkpoint(self, source: str) -> dict | None:
        with self.connect() as db:
            row = db.execute("SELECT * FROM ingest_state WHERE source = ?", (source,)).fetchone()
            return dict(row) if row else None

    # -- investigation queue ---------------------------------------------
    def claim(self, owner: str, lease_seconds: float) -> dict | None:
        """Atomically take the most severe, then oldest, due task. One claim is one attempt."""
        now = self.clock()
        with self.connect(write=True) as db:
            row = db.execute(
                "UPDATE incidents SET investigation_status = 'running', lease_owner = ?, "
                "lease_expires_at = ?, investigation_attempts = investigation_attempts + 1, "
                "auto_attempts = auto_attempts + 1, investigation_error = NULL, error_kind = NULL "
                "WHERE id = (SELECT id FROM incidents WHERE investigation_status = 'pending' "
                "AND (next_attempt_at IS NULL OR next_attempt_at <= ?) "
                f"ORDER BY {self.SORTS['severity']} DESC, id LIMIT 1) RETURNING *",
                (owner, _iso(now + timedelta(seconds=lease_seconds)), _iso(now))).fetchone()
            if row is None:
                return None
            db.execute("INSERT INTO investigation_history (incident_id, attempt, worker, "
                       "started_at, outcome) VALUES (?, ?, ?, ?, 'running')",
                       (row["id"], row["investigation_attempts"], owner, _iso(now)))
            return dict(row)

    def _finish(self, db, task: dict, owner: str, outcome: str, assignments: str, params: dict,
                kind=None, error=None, metrics=None) -> bool:
        """Leave 'running', but only while this worker still holds the lease."""
        cursor = db.execute(
            f"UPDATE incidents SET {assignments}, lease_owner = NULL, lease_expires_at = NULL "
            "WHERE id = :id AND investigation_status = 'running' AND lease_owner = :owner "
            "AND investigation_attempts = :attempt",
            {**params, "id": task["id"], "owner": owner, "attempt": task["investigation_attempts"]})
        if cursor.rowcount != 1:
            return False
        db.execute("UPDATE investigation_history SET finished_at = ?, outcome = ?, error_kind = ?, "
                   "error = ?, metrics = ? WHERE incident_id = ? AND attempt = ?",
                   (_iso(self.clock()), outcome, kind, error, json.dumps(metrics or {}),
                    task["id"], task["investigation_attempts"]))
        return True

    def complete(self, task: dict, owner: str, *, interpretation: dict, sources: list,
                 markdown: str, model: str, metrics: dict) -> int | None:
        """Store a validated report as a new revision. None if the lease was lost."""
        now = _iso(self.clock())
        with self.connect(write=True) as db:
            if not self._finish(db, task, owner, "completed",
                                "investigation_status = 'completed', ai_report = :report, "
                                "report_version = :version, investigated_at = :now, "
                                "next_attempt_at = NULL, auto_attempts = 0",
                                {"report": markdown, "version": REPORT_VERSION, "now": now},
                                metrics=metrics):
                return None
            revision = db.execute("SELECT COALESCE(MAX(revision), 0) + 1 FROM report_revisions "
                                  "WHERE incident_id = ?", (task["id"],)).fetchone()[0]
            db.execute("INSERT INTO report_revisions (incident_id, revision, report_version, "
                       "created_at, model, interpretation, sources, metrics, markdown) "
                       "VALUES (?,?,?,?,?,?,?,?,?)",
                       (task["id"], revision, REPORT_VERSION, now, model,
                        json.dumps(interpretation), json.dumps(sources), json.dumps(metrics), markdown))
            self._audit(db, task["id"], "ai-worker", "investigation_completed",
                        {"revision": revision, "version": REPORT_VERSION})
            return revision

    def fail(self, task: dict, owner: str, kind: str, error: str, retry_in: float | None,
             count_attempt: bool = True, metrics: dict | None = None) -> bool:
        """Record a failed attempt; reschedule when retry_in is given."""
        error = str(error)[:2000]
        due = _iso(self.clock() + timedelta(seconds=retry_in)) if retry_in is not None else None
        with self.connect(write=True) as db:
            done = self._finish(
                db, task, owner, "failed" if count_attempt else "interrupted",
                "investigation_status = :status, investigation_error = :error, error_kind = :kind, "
                "next_attempt_at = :due, auto_attempts = auto_attempts - :refund",
                {"status": "pending" if due else "failed", "error": error, "kind": kind, "due": due,
                 "refund": 0 if count_attempt else 1}, kind, error, metrics)
            if done and not due:
                self._audit(db, task["id"], "ai-worker", "investigation_failed", {"kind": kind})
            return done

    def recover_stale(self, max_attempts: int) -> int:
        """Return tasks whose worker vanished to the queue, or fail them at the limit."""
        now = _iso(self.clock())
        with self.connect(write=True) as db:
            rows = db.execute("SELECT id, investigation_attempts, auto_attempts FROM incidents "
                              "WHERE investigation_status = 'running' AND "
                              "(lease_expires_at IS NULL OR lease_expires_at <= ?)", (now,)).fetchall()
            for row in rows:
                exhausted = row["auto_attempts"] >= max_attempts
                db.execute("UPDATE incidents SET investigation_status = ?, lease_owner = NULL, "
                           "lease_expires_at = NULL, error_kind = 'interrupted', "
                           "investigation_error = 'The worker stopped before finishing' WHERE id = ?",
                           ("failed" if exhausted else "pending", row["id"]))
                db.execute("UPDATE investigation_history SET outcome = 'interrupted', finished_at = ? "
                           "WHERE incident_id = ? AND outcome = 'running'", (now, row["id"]))
                self._audit(db, row["id"], "system", "investigation_recovered",
                            {"requeued": not exhausted})
            return len(rows)

    # -- analyst actions -------------------------------------------------
    def _incident_row(self, db, incident_id: int):
        row = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row is None:
            raise KeyError(incident_id)
        return row

    def request_investigation(self, incident_id: int, actor: str):
        """Queue a retry or a new revision. Unverifiable evidence is refused."""
        with self.connect(write=True) as db:
            row = self._incident_row(db, incident_id)
            if row["investigation_status"] in ("pending", "running"):
                raise ConflictError("An investigation is already queued or running")
            try:
                facts = verify(json.loads(row["alert_data"]), json.loads(row["evidence"]),
                               self.detection)
            except (EvidenceError, ValueError) as error:
                raise ConflictError(f"Stored evidence cannot be verified: {error}") from error
            db.execute("UPDATE incidents SET investigation_status = 'pending', auto_attempts = 0, "
                       "next_attempt_at = NULL, investigation_error = NULL, error_kind = NULL "
                       "WHERE id = ?", (incident_id,))
            if row["severity"] == "unclassified" and row["severity_source"] is None:
                assessment = assess(facts, self.detection)
                db.execute("UPDATE incidents SET severity = ?, severity_source = 'rule', "
                           "assessment = ? WHERE id = ?",
                           (assessment["severity"], json.dumps(assessment), incident_id))
                self._audit(db, incident_id, "system", "severity_changed",
                            {"from": "unclassified", "to": assessment["severity"],
                             "reason": "rule-based assessment"})
            self._audit(db, incident_id, actor, "investigation_requested")

    def set_status(self, incident_id: int, status: str, actor: str, reason: str = ""):
        if status not in STATUSES:
            raise ValueError("Invalid incident status")
        with self.connect(write=True) as db:
            row = self._incident_row(db, incident_id)
            if status not in TRANSITIONS.get(row["status"], STATUSES):
                raise ConflictError(f"Cannot change status from {row['status']} to {status}")
            db.execute("UPDATE incidents SET status = ?, acknowledged_at = "
                       "COALESCE(acknowledged_at, ?) WHERE id = ?",
                       (status, _iso(self.clock()), incident_id))
            self._audit(db, incident_id, actor, "status_changed",
                        {"from": row["status"], "to": status, "reason": reason[:500]})

    def set_severity(self, incident_id: int, severity: str, actor: str, reason: str = ""):
        if severity not in SEVERITIES:
            raise ValueError("Invalid incident severity")
        with self.connect(write=True) as db:
            row = self._incident_row(db, incident_id)
            db.execute("UPDATE incidents SET severity = ?, severity_source = 'analyst' WHERE id = ?",
                       (severity, incident_id))
            self._audit(db, incident_id, actor, "severity_changed",
                        {"from": row["severity"], "to": severity, "reason": reason[:500]})

    def add_note(self, incident_id: int, body: str, actor: str):
        body = body.strip()
        if not body or len(body) > MAX_NOTE:
            raise ValueError(f"A note must contain 1 to {MAX_NOTE} characters")
        with self.connect(write=True) as db:
            self._incident_row(db, incident_id)
            db.execute("INSERT INTO analyst_notes (incident_id, author, body, created_at) "
                       "VALUES (?, ?, ?, ?)", (incident_id, actor, body, _iso(self.clock())))
            self._audit(db, incident_id, actor, "note_added", {"length": len(body)})

    # -- queries ---------------------------------------------------------
    def get(self, incident_id: int) -> dict:
        """The incident with facts re-verified now, never trusted from storage."""
        with self.connect() as db:
            incident = dict(self._incident_row(db, incident_id))

            def rows(sql):
                return [dict(row) for row in db.execute(sql, (incident_id,))]
            incident["notes"] = rows("SELECT * FROM analyst_notes WHERE incident_id = ? ORDER BY id")
            incident["audit"] = rows("SELECT * FROM audit_log WHERE incident_id = ? ORDER BY id DESC")
            incident["history"] = rows(
                "SELECT * FROM investigation_history WHERE incident_id = ? ORDER BY id DESC")
            incident["revisions"] = rows(
                "SELECT * FROM report_revisions WHERE incident_id = ? ORDER BY revision DESC")
        incident["alert_data"] = json.loads(incident["alert_data"])
        incident["evidence"] = json.loads(incident["evidence"])
        incident["assessment"] = json.loads(incident["assessment"] or "null")
        for item in incident["audit"]:
            item["detail"] = json.loads(item["detail"])
        for item in incident["revisions"]:
            for name in ("interpretation", "sources", "metrics"):
                item[name] = json.loads(item[name] or "null")
        try:
            incident["facts"] = verify(incident["alert_data"], incident["evidence"], self.detection)
            incident["evidence_error"] = None
        except EvidenceError as error:
            incident["facts"], incident["evidence_error"] = None, str(error)
        incident["related"] = self.related(incident)
        incident["episode"] = self._episode_scope(incident)
        return incident

    def _episode_scope(self, incident: dict) -> dict | None:
        """Everything ingested in the episode, beyond the frozen trigger evidence."""
        facts = incident["facts"]
        if (not facts or incident["alert_type"] not in (BRUTE_FORCE, SPRAYING, DISTRIBUTED)
                or incident["episode_events"] <= facts["event_count"]):
            return None
        where, params = ["event = 'login_failed'", "time_utc BETWEEN ? AND ?"], [
            _iso(datetime.fromisoformat(incident[name])) for name in ("first_event_at", "last_event_at")]
        for column, key, kinds in (("source_ip", "source_ips", (BRUTE_FORCE, SPRAYING)),
                                   ("username", "accounts", (BRUTE_FORCE, DISTRIBUTED))):
            if incident["alert_type"] in kinds:
                where.append(f"{column} = ?")
                params.append(facts[key][0])
        with self.connect() as db:
            rows = db.execute("SELECT DISTINCT username, source_ip FROM auth_events WHERE "
                              + " AND ".join(where) + " LIMIT 500", params).fetchall()
        return {"events": incident["episode_events"],
                "accounts": sorted({row["username"] for row in rows}),
                "source_ips": sorted({row["source_ip"] for row in rows})}

    @staticmethod
    def _relation_view(row) -> dict:
        evidence = json.loads(row["evidence"]) if isinstance(row["evidence"], str) else row["evidence"]
        return {"accounts": {e["username"] for e in evidence},
                "source_ips": {e["source_ip"] for e in evidence},
                "event_ids": {e["event_id"] for e in evidence if "event_id" in e},
                "first": row["first_event_at"], "last": row["last_event_at"]}

    def related(self, incident: dict, limit: int = 20) -> list[dict]:
        window_minutes = self.correlation_minutes
        if not incident["first_event_at"]:
            return []
        margin = timedelta(minutes=window_minutes)
        low = (datetime.fromisoformat(incident["first_event_at"]) - margin).isoformat()
        high = (datetime.fromisoformat(incident["last_event_at"]) + margin).isoformat()
        with self.connect() as db:
            rows = db.execute("SELECT * FROM incidents WHERE id != ? AND first_event_at <= ? AND "
                              "last_event_at >= ? ORDER BY id DESC LIMIT 200",
                              (incident["id"], high, low)).fetchall()
        view, found = self._relation_view(incident), []
        for row in rows:
            relation = relate(view, self._relation_view(row), window_minutes)
            if relation:
                found.append({key: row[key] for key in
                              ("id", "alert_type", "severity", "status", "first_event_at")} | relation)
        found.sort(key=lambda item: (item["strength"] != "strong", item["id"]))
        return found[:limit]

    SORTS = {"id": "id", "severity": "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
             "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END", "type": "alert_type",
             "time": "COALESCE(first_event_at, created_at)", "status": "status",
             "investigation": "investigation_status", "account": "username"}

    def search(self, *, text="", severity="", status="", investigation="", alert_type="",
               since="", until="", sort="id", descending=True, page=1, per_page=25):
        where, params = [], []
        for column, value in (("severity", severity), ("status", status),
                              ("investigation_status", investigation), ("alert_type", alert_type)):
            if value:
                where.append(f"{column} = ?")
                params.append(value)
        if text:
            escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where.append("(username LIKE ? ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\' "
                         "OR CAST(id AS TEXT) = ?)")
            params += [f"%{escaped}%", f"%{escaped}%", text.lstrip("#")]
        for operator, value in ((">=", since), ("<", until)):
            if value:
                where.append(f"COALESCE(first_event_at, created_at) {operator} ?")
                params.append(value)
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        order = self.SORTS.get(sort, "id")
        direction = "DESC" if descending else "ASC"
        with self.connect() as db:
            total = db.execute(f"SELECT COUNT(*) FROM incidents {clause}", params).fetchone()[0]
            rows = db.execute(f"SELECT * FROM incidents {clause} ORDER BY {order} {direction}, "
                              "id DESC LIMIT ? OFFSET ?",
                              (*params, per_page, (max(page, 1) - 1) * per_page)).fetchall()
        return [dict(row) for row in rows], total

    def summary(self) -> dict:
        with self.connect() as db:
            def grouped(column, extra=""):
                return {row[0]: row[1] for row in db.execute(
                    f"SELECT {column}, COUNT(*) FROM incidents {extra} GROUP BY {column}")}
            unresolved = "WHERE status IN ('open', 'investigating')"
            return {
                "total": db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
                "status": grouped("status"), "types": grouped("alert_type"),
                "investigations": {name: 0 for name in INVESTIGATION_STATUSES}
                | grouped("investigation_status"),
                "active_severity": grouped("severity", unresolved),
                "events": db.execute("SELECT COUNT(*) FROM auth_events").fetchone()[0],
            }

    def daily_counts(self, days: int = 14) -> list[dict]:
        """Incidents per UTC day of activity, ending at the most recent one."""
        with self.connect() as db:
            rows = db.execute("SELECT substr(COALESCE(first_event_at, created_at), 1, 10) AS day, "
                              "alert_type, COUNT(*) AS total FROM incidents GROUP BY day, alert_type "
                              "ORDER BY day").fetchall()
        if not rows:
            return []
        end = datetime.fromisoformat(rows[-1]["day"])
        series = {(end - timedelta(days=i)).date().isoformat(): {} for i in reversed(range(days))}
        for row in rows:
            if row["day"] in series:
                series[row["day"]][row["alert_type"]] = row["total"]
        return [{"day": day, "counts": counts} for day, counts in series.items()]

    def recent_events(self, limit: int = 20) -> list[dict]:
        with self.connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT * FROM auth_events ORDER BY seq DESC LIMIT ?", (limit,))]

    def recent_audit(self, limit: int = 200) -> list[dict]:
        with self.connect() as db:
            rows = [dict(row) for row in db.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]
        for row in rows:
            row["detail"] = json.loads(row["detail"])
        return rows

    # -- component health ------------------------------------------------
    def heartbeat(self, name: str, state: str, detail: str = ""):
        with self.connect(write=True) as db:
            db.execute("INSERT INTO components VALUES (?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE "
                       "SET state = excluded.state, detail = excluded.detail, pid = excluded.pid, "
                       "updated_at = excluded.updated_at",
                       (name, state, detail[:300], os.getpid(), _iso(self.clock())))

    def components(self, stale_after: float = 20) -> dict[str, dict]:
        """A component is only 'live' if it reported recently."""
        now, result = self.clock(), {}
        with self.connect() as db:
            for row in db.execute("SELECT * FROM components"):
                age = (now - datetime.fromisoformat(row["updated_at"])).total_seconds()
                state = row["state"]
                if state != "stopped" and age > stale_after:
                    state = "not responding"
                result[row["name"]] = {"state": state, "detail": row["detail"], "age": round(age)}
        return result


def _statements(script: str):
    buffer = ""
    for line in script.splitlines():
        buffer += line + "\n"
        if sqlite3.complete_statement(buffer):
            yield buffer
            buffer = ""
