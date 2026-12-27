
import json
import sqlite3

from pathlib import Path
from datetime import datetime, timezone


DATABASE_PATH = Path("security_incidents.db")


def now():
    return datetime.now(timezone.utc).isoformat()


def get_connection():

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=30
    )

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 30000")

    return connection


def initialise_database():

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incidents (

                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'unclassified',
                username TEXT,
                source_ip TEXT,
                alert_data TEXT NOT NULL,
                evidence TEXT NOT NULL,
                ai_report TEXT,
                status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL,
                investigated_at TEXT,
                investigation_status TEXT NOT NULL DEFAULT 'pending',
                investigation_error TEXT,
                investigation_attempts INTEGER NOT NULL DEFAULT 0,
                report_version TEXT NOT NULL DEFAULT 'legacy'

            )
        """)

        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        migrations = {
            "investigation_status":
                "TEXT NOT NULL DEFAULT 'pending'",

            "investigation_error":
                "TEXT",

            "investigation_attempts":
                "INTEGER NOT NULL DEFAULT 0",

            "report_version":
                "TEXT NOT NULL DEFAULT 'legacy'"
        }

        for column, definition in migrations.items():

            if column not in existing_columns:

                connection.execute(
                    f"""
                    ALTER TABLE incidents
                    ADD COLUMN {column} {definition}
                    """
                )

        # Preserve old completed reports but identify them
        # as legacy reports requiring review.

        connection.execute("""
            UPDATE incidents

            SET investigation_status = 'completed',
                report_version = 'legacy'

            WHERE ai_report IS NOT NULL
            AND TRIM(ai_report) != ''
            AND investigation_status = 'pending'
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_incidents_investigation

            ON incidents(investigation_status)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_incidents_created

            ON incidents(created_at)
        """)

        connection.commit()


def save_incident(
    fingerprint,
    alert,
    evidence,
    ai_report=None
):

    username = (
        alert.get("username")
        or ", ".join(alert.get("accounts", []))
    )

    source_ip = (
        alert.get("source_ip")
        or ", ".join(alert.get("source_ips", []))
    )

    report = ai_report or None

    with get_connection() as connection:

        cursor = connection.execute("""
            INSERT OR IGNORE INTO incidents (

                fingerprint,
                alert_type,
                severity,
                username,
                source_ip,
                alert_data,
                evidence,
                ai_report,
                status,
                created_at,
                investigated_at,
                investigation_status,
                report_version

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

        """, (
            fingerprint,
            alert["type"],
            "unclassified",
            username,
            source_ip,
            json.dumps(alert),
            json.dumps(evidence),
            report,
            "open",
            now(),
            now() if report else None,
            "completed" if report else "pending",
            "v3" if report else "pending"
        ))

        connection.commit()

        return cursor.rowcount == 1


def update_evidence(fingerprint, evidence):

    with get_connection() as connection:

        cursor = connection.execute("""
            UPDATE incidents

            SET evidence = ?

            WHERE fingerprint = ?

        """, (
            json.dumps(evidence),
            fingerprint
        ))

        connection.commit()

        return cursor.rowcount > 0


def mark_investigation_started(fingerprint):

    with get_connection() as connection:

        cursor = connection.execute("""
            UPDATE incidents

            SET investigation_status = 'running',
                investigation_attempts = investigation_attempts + 1,
                investigation_error = NULL

            WHERE fingerprint = ?

            AND investigation_status IN (
                'pending',
                'failed',
                'running'
            )

        """, (fingerprint,))

        connection.commit()

        return cursor.rowcount > 0


def update_report(fingerprint, report):

    if not isinstance(report, str) or not report.strip():
        raise ValueError("AI report cannot be empty.")

    with get_connection() as connection:

        cursor = connection.execute("""
            UPDATE incidents

            SET ai_report = ?,
                investigated_at = ?,
                investigation_status = 'completed',
                investigation_error = NULL,
                report_version = 'v3'

            WHERE fingerprint = ?

        """, (
            report,
            now(),
            fingerprint
        ))

        connection.commit()

        return cursor.rowcount > 0


def mark_investigation_failed(fingerprint, error):

    with get_connection() as connection:

        cursor = connection.execute("""
            UPDATE incidents

            SET investigation_status = 'failed',
                investigation_error = ?

            WHERE fingerprint = ?

            AND investigation_status != 'completed'

        """, (
            str(error)[:2000],
            fingerprint
        ))

        connection.commit()

        return cursor.rowcount > 0


def get_pending_incidents(limit=50):

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT *

            FROM incidents

            WHERE investigation_status IN (
                'pending',
                'failed',
                'running'
            )

            ORDER BY id ASC

            LIMIT ?

        """, (limit,)).fetchall()

        return [dict(row) for row in rows]


def get_incidents():

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT *

            FROM incidents

            ORDER BY id DESC

        """).fetchall()

        return [dict(row) for row in rows]


def update_severity(incident_id, severity):

    allowed = [
        "low",
        "medium",
        "high",
        "critical",
        "unclassified"
    ]

    if severity not in allowed:
        raise ValueError("Invalid incident severity.")

    with get_connection() as connection:

        cursor = connection.execute("""
            UPDATE incidents

            SET severity = ?

            WHERE id = ?

        """, (severity, incident_id))

        connection.commit()

        return cursor.rowcount > 0


def update_status(incident_id, new_status):

    allowed = [
        "open",
        "investigating",
        "resolved"
    ]

    if new_status not in allowed:
        raise ValueError("Invalid incident status.")

    with get_connection() as connection:

        cursor = connection.execute("""
            UPDATE incidents

            SET status = ?

            WHERE id = ?

        """, (new_status, incident_id))

        connection.commit()

        return cursor.rowcount > 0


def get_database_summary():

    with get_connection() as connection:

        total = connection.execute("""
            SELECT COUNT(*)
            FROM incidents
        """).fetchone()[0]

        rows = connection.execute("""
            SELECT
                investigation_status,
                COUNT(*) AS total

            FROM incidents

            GROUP BY investigation_status

        """).fetchall()

        statuses = {
            "pending": 0,
            "running": 0,
            "completed": 0,
            "failed": 0
        }

        for row in rows:

            statuses[row["investigation_status"]] = (
                row["total"]
            )

        return {
            "total": total,
            "investigations": statuses
        }


if __name__ == "__main__":

    initialise_database()

    summary = get_database_summary()

    print("=" * 45)
    print("SECURITY INCIDENT DATABASE")
    print("=" * 45)

    print("Database:", DATABASE_PATH.resolve())
    print("Total incidents:", summary["total"])

    for status, count in summary["investigations"].items():

        print(f"{status.title()}: {count}")
