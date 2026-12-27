
import json
import time
import hashlib
import ipaddress
import queue
import threading
import re
import requests

from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

from log_analyzer import (
    TIME_WINDOW_MINUTES,
    detect_brute_force,
    detect_password_spraying,
    detect_distributed_brute_force,
    detect_success_after_failures,
    detect_off_hours_logins
)

from incident_database import (
    initialise_database,
    save_incident,
    update_report,
    mark_investigation_started,
    mark_investigation_failed,
    get_pending_incidents
)

from report_engine import generate_verified_report


# ==========================================
# CONFIGURATION
# ==========================================

LOG_FILE = Path("logs/auth_logs.jsonl")
REPORT_FOLDER = Path("reports")

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "qwen3:8b"

POLL_INTERVAL = 1
MAX_EVENTS = 10000
EVIDENCE_LIMIT = 100

MAX_OUTPUT_TOKENS = 500
RETRY_OUTPUT_TOKENS = 700

MAX_INVESTIGATION_RETRIES = 2
REQUEST_TIMEOUT = 240

recent_events = deque(maxlen=MAX_EVENTS)

seen_alerts = set()

investigation_queue = queue.Queue()

stop_worker = threading.Event()

output_lock = threading.Lock()


def log(message=""):

    with output_lock:
        print(message, flush=True)


# ==========================================
# PARSE AUTHENTICATION EVENTS
# ==========================================

def parse_event(line):

    event = json.loads(line)

    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object.")

    required_fields = [
        "timestamp",
        "username",
        "source_ip",
        "event"
    ]

    for field in required_fields:

        if not isinstance(event.get(field), str):
            raise ValueError(f"Invalid field: {field}")

        if not event[field].strip():
            raise ValueError(f"Empty field: {field}")

    if event["event"] not in [
        "login_success",
        "login_failed"
    ]:
        raise ValueError("Unknown authentication event.")

    event["source_ip"] = str(
        ipaddress.ip_address(event["source_ip"].strip())
    )

    event["username"] = event["username"].strip()

    parsed_time = datetime.fromisoformat(
        event["timestamp"].replace("Z", "+00:00")
    )

    if parsed_time.tzinfo is None:
        parsed_time = parsed_time.replace(
            tzinfo=timezone.utc
        )

    event["parsed_time"] = parsed_time.astimezone(
        timezone.utc
    )

    return event


def clean_event(event):

    return {
        "timestamp": event["timestamp"],
        "username": event["username"],
        "source_ip": event["source_ip"],
        "event": event["event"]
    }


# ==========================================
# DETECTION WINDOW
# ==========================================

def get_window_events(events, current_event):

    window_start = (
        current_event["parsed_time"]
        - timedelta(minutes=TIME_WINDOW_MINUTES)
    )

    return [
        event for event in events
        if (
            window_start
            <= event["parsed_time"]
            <= current_event["parsed_time"]
        )
    ]


# ==========================================
# DETECTION ENGINE
# ==========================================

def detect_for_event(events, current_event):

    window = get_window_events(
        events,
        current_event
    )

    detectors = [
        detect_brute_force,
        detect_password_spraying,
        detect_distributed_brute_force,
        detect_success_after_failures,
        detect_off_hours_logins
    ]

    alerts = []

    for detector in detectors:
        alerts.extend(detector(window))

    unique = {}

    for alert in alerts:

        key = json.dumps(
            alert,
            sort_keys=True
        )

        unique[key] = alert

    return list(unique.values())


# ==========================================
# INCIDENT FINGERPRINT
# ==========================================

def create_fingerprint(alert, current_event):

    alert_type = alert["type"]

    if alert_type == "POSSIBLE_BRUTE_FORCE":

        identity = [
            alert_type,
            alert["source_ip"],
            alert["username"]
        ]

    elif alert_type == "POSSIBLE_PASSWORD_SPRAYING":

        identity = [
            alert_type,
            alert["source_ip"],
            sorted(alert["accounts"])
        ]

    elif alert_type == "POSSIBLE_DISTRIBUTED_BRUTE_FORCE":

        identity = [
            alert_type,
            alert["username"],
            sorted(alert["source_ips"])
        ]

    elif alert_type == "SUCCESS_AFTER_REPEATED_FAILURES":

        identity = [
            alert_type,
            alert["source_ip"],
            alert["username"]
        ]

    elif alert_type == "OFF_HOURS_SUCCESSFUL_LOGIN":

        identity = [
            alert_type,
            alert["source_ip"],
            alert["username"],
            alert["timestamp"]
        ]

    else:

        identity = [alert_type, alert]

    if alert_type == "OFF_HOURS_SUCCESSFUL_LOGIN":

        bucket = alert["timestamp"]

    else:

        bucket = int(
            current_event["parsed_time"].timestamp() // 300
        )

    data = {
        "identity": identity,
        "bucket": bucket
    }

    serialized = json.dumps(
        data,
        sort_keys=True
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


# ==========================================
# FILTER RELEVANT EVIDENCE
# ==========================================

def filter_evidence_for_alert(alert, events):

    alert_type = alert["type"]

    relevant = []

    for event in events:

        if alert_type == "POSSIBLE_BRUTE_FORCE":

            match = (
                event["username"] == alert["username"]
                and event["source_ip"] == alert["source_ip"]
                and event["event"] == "login_failed"
            )

        elif alert_type == "POSSIBLE_PASSWORD_SPRAYING":

            match = (
                event["source_ip"] == alert["source_ip"]
                and event["username"] in alert["accounts"]
                and event["event"] == "login_failed"
            )

        elif alert_type == "POSSIBLE_DISTRIBUTED_BRUTE_FORCE":

            match = (
                event["username"] == alert["username"]
                and event["source_ip"] in alert["source_ips"]
                and event["event"] == "login_failed"
            )

        elif alert_type == "SUCCESS_AFTER_REPEATED_FAILURES":

            match = (
                event["username"] == alert["username"]
                and event["source_ip"] == alert["source_ip"]
            )

        elif alert_type == "OFF_HOURS_SUCCESSFUL_LOGIN":

            match = (
                event["timestamp"] == alert["timestamp"]
                and event["username"] == alert["username"]
                and event["source_ip"] == alert["source_ip"]
                and event["event"] == "login_success"
            )

        else:

            match = False

        if match:
            relevant.append(event)

    relevant.sort(
        key=lambda event: event["parsed_time"]
    )

    return [
        clean_event(event)
        for event in relevant[-EVIDENCE_LIMIT:]
    ]


# ==========================================
# EVIDENCE VERIFICATION
# ==========================================

def evidence_is_sufficient(alert, evidence):

    try:

        generate_verified_report(
            alert,
            evidence
        )

        return True

    except Exception as error:

        log(
            "Evidence verification failed: "
            + str(error)
        )

        return False


def get_relevant_evidence(alert, events, current_event):

    window = get_window_events(
        events,
        current_event
    )

    evidence = filter_evidence_for_alert(
        alert,
        window
    )

    if not evidence_is_sufficient(
        alert,
        evidence
    ):
        return []

    return evidence


# ==========================================
# AI RESPONSE VALIDATION
# ==========================================

def validate_ai_interpretation(
    interpretation,
    facts
):

    if not isinstance(interpretation, str):
        raise ValueError("Invalid AI interpretation.")

    interpretation = interpretation.strip()

    if len(interpretation) < 80:
        raise ValueError("AI interpretation is too short.")

    if len(interpretation) > 12000:
        raise ValueError("AI interpretation exceeds size limit.")

    required_sections = [
        "POSSIBLE EXPLANATION",
        "ALTERNATIVE EXPLANATIONS",
        "RISK CONSIDERATIONS",
        "RECOMMENDED INVESTIGATION"
    ]

    lowered = interpretation.casefold()

    positions = []

    for section in required_sections:

        position = lowered.find(section.casefold())

        if position == -1:

            raise ValueError(
                "Missing AI report section: " + section
            )

        positions.append(position)

    if positions != sorted(positions):

        raise ValueError(
            "AI report sections are in the wrong order."
        )

    # Check that every section contains meaningful text.

    for index, position in enumerate(positions):

        start = position + len(required_sections[index])

        end = (
            positions[index + 1]
            if index + 1 < len(positions)
            else len(interpretation)
        )

        body = interpretation[start:end]

        body = re.sub(
            r"^[\s:#*._\-0-9]+",
            "",
            body
        ).strip()

        if len(body) < 15:

            raise ValueError(
                "Incomplete AI report section: "
                + required_sections[index]
            )

    # Validate evidence references.

    valid_ids = {
        event["evidence_id"]
        for event in facts["timeline"]
    }

    cited_ids = set(
        re.findall(
            r"\bE\d{3}\b",
            interpretation
        )
    )

    if not cited_ids:

        raise ValueError(
            "AI report contains no evidence references."
        )

    invalid_ids = cited_ids - valid_ids

    if invalid_ids:

        raise ValueError(
            "AI referenced nonexistent evidence: "
            + ", ".join(sorted(invalid_ids))
        )

    # Check that the model does not invent IP addresses.

    allowed_ips = set(facts["source_ips"])

    mentioned_ips = set(
        re.findall(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            interpretation
        )
    )

    unsupported_ips = mentioned_ips - allowed_ips

    if unsupported_ips:

        raise ValueError(
            "AI mentioned unsupported IP addresses: "
            + ", ".join(sorted(unsupported_ips))
        )

    return True


# ==========================================
# QWEN INVESTIGATION
# ==========================================

def investigate_alert(
    alert,
    evidence,
    output_tokens=MAX_OUTPUT_TOKENS
):

    verified_report, facts = generate_verified_report(
        alert,
        evidence
    )

    system_prompt = """
You are a defensive cybersecurity SOC analyst.

Python has independently verified the supplied authentication
events against a detection rule.

Interpret ONLY the verified facts supplied to you.

Return exactly these four sections in this order:

1. POSSIBLE EXPLANATION
2. ALTERNATIVE EXPLANATIONS
3. RISK CONSIDERATIONS
4. RECOMMENDED INVESTIGATION

Write one or two concise sentences under each heading.

STRICT RULES:

- Use only the supplied verified facts.
- Do not invent events, IP addresses or usernames.
- Do not claim malicious intent is proven.
- Do not claim account compromise without proof.
- Do not invent IP reputation or geographic information.
- Cite factual observations using IDs such as [E001].
- Distinguish observed facts from possible explanations.
- Recommend defensive investigation only.
- Do not claim to have performed actions.
- Do not recommend automatic blocking.
- Do not include an introduction or conclusion.
- Complete all four sections.
"""

    user_prompt = f"""
Investigate this security incident.

VERIFIED FACTS:

{json.dumps(facts, indent=2)}

Write a concise, complete investigation using the four
required sections.

Use only valid evidence IDs from the supplied timeline.
"""

    payload = {

        "model": MODEL,

        "messages": [
            {
                "role": "system",
                "content": system_prompt
            },
            {
                "role": "user",
                "content": user_prompt
            }
        ],

        "think": False,

        "stream": False,

        "keep_alive": "10m",

        "options": {
            "num_predict": output_tokens,
            "num_ctx": 4096,
            "temperature": 0.2
        }
    }

    response = requests.post(
        OLLAMA_URL,
        json=payload,
        timeout=REQUEST_TIMEOUT
    )

    response.raise_for_status()

    result = response.json()

    if result.get("error"):
        raise RuntimeError(result["error"])

    if result.get("done") is False:
        raise ValueError("Ollama did not finish the response.")

    if result.get("done_reason") == "length":

        raise ValueError(
            "AI response was truncated. Tokens generated: "
            + str(result.get("eval_count", "unknown"))
        )

    interpretation = (
        result.get("message", {})
        .get("content", "")
        .strip()
    )

    validate_ai_interpretation(
        interpretation,
        facts
    )

    return verified_report, interpretation, facts


# ==========================================
# ASSEMBLE FINAL REPORT
# ==========================================

def build_final_report(
    verified_report,
    interpretation
):

    marker = "## AI Interpretation"

    # Find the heading, not an exact placeholder sentence.
    # This avoids the previous report-structure error.

    position = verified_report.rfind(marker)

    if position == -1:

        raise ValueError(
            "Verified report is missing its AI Interpretation heading."
        )

    base_report = verified_report[:position].rstrip()

    final_report = (
        base_report
        + "\n\n"
        + marker
        + "\n\n"
        + interpretation.strip()
        + "\n\n"
        + "**Interpretation status:** "
        + "AI-generated hypotheses; observations are grounded "
        + "in independently verified evidence."
    )

    return final_report


# ==========================================
# SAVE REPORT
# ==========================================

def save_report(
    fingerprint,
    alert,
    evidence,
    report
):

    REPORT_FOLDER.mkdir(
        parents=True,
        exist_ok=True
    )

    report_path = REPORT_FOLDER / (
        f"incident_{fingerprint[:16]}.md"
    )

    with open(
        report_path,
        "w",
        encoding="utf-8"
    ) as file:

        file.write(
            "# Security Incident Investigation\n\n"
        )

        file.write("Report version: v3\n\n")

        file.write(
            "Generated: "
            + datetime.now(timezone.utc).isoformat()
            + "\n\n"
        )

        file.write("## Original Alert\n\n")

        file.write(
            "```json\n"
            + json.dumps(alert, indent=2)
            + "\n```\n\n"
        )

        file.write(report)

    return report_path


# ==========================================
# BACKGROUND AI WORKER
# ==========================================

def investigation_worker():

    log("[AI WORKER] Background worker started.")

    while (
        not stop_worker.is_set()
        or not investigation_queue.empty()
    ):

        try:

            task = investigation_queue.get(
                timeout=1
            )

        except queue.Empty:

            continue

        fingerprint = task["fingerprint"]
        alert = task["alert"]
        evidence = task["evidence"]

        try:

            for attempt in range(
                1,
                MAX_INVESTIGATION_RETRIES + 1
            ):

                started = mark_investigation_started(
                    fingerprint
                )

                if not started:

                    log(
                        "Could not start incident: "
                        + fingerprint[:12]
                    )

                    break

                log("\n" + "=" * 55)
                log("INDIVIDUAL AI INVESTIGATION")
                log("Incident: " + alert["type"])

                log(
                    f"Attempt: {attempt}/"
                    f"{MAX_INVESTIGATION_RETRIES}"
                )

                log("=" * 55)

                try:

                    token_budget = (
                        MAX_OUTPUT_TOKENS
                        if attempt == 1
                        else RETRY_OUTPUT_TOKENS
                    )

                    verified_report, interpretation, facts = (
                        investigate_alert(
                            alert,
                            evidence,
                            token_budget
                        )
                    )

                    final_report = build_final_report(
                        verified_report,
                        interpretation
                    )

                    report_path = save_report(
                        fingerprint,
                        alert,
                        evidence,
                        final_report
                    )

                    updated = update_report(
                        fingerprint,
                        final_report
                    )

                    if not updated:

                        raise RuntimeError(
                            "Could not update incident database."
                        )

                    log("\nAI INVESTIGATION REPORT\n")

                    log(final_report)

                    log("\nInvestigation completed.")

                    log(
                        "Verified evidence events: "
                        + str(facts["event_count"])
                    )

                    log(
                        "Report saved: "
                        + str(report_path)
                    )

                    break

                except Exception as error:

                    log(
                        "\nInvestigation failed: "
                        + str(error)
                    )

                    if attempt < MAX_INVESTIGATION_RETRIES:

                        log("Retrying in 5 seconds...")

                        time.sleep(5)

                    else:

                        mark_investigation_failed(
                            fingerprint,
                            error
                        )

                        log(
                            "Incident marked as failed."
                        )

        finally:

            investigation_queue.task_done()


# ==========================================
# QUEUE INCIDENT
# ==========================================

def queue_incident(
    fingerprint,
    alert,
    evidence
):

    if not evidence_is_sufficient(
        alert,
        evidence
    ):

        log(
            "Incident rejected: evidence verification failed."
        )

        return False

    saved = save_incident(
        fingerprint,
        alert,
        evidence
    )

    if not saved:

        log("Duplicate incident. Skipping.")

        return False

    investigation_queue.put({

        "fingerprint": fingerprint,

        "alert": alert,

        "evidence": evidence

    })

    log("Incident saved and queued for investigation.")

    return True


# ==========================================
# PROCESS NEW EVENT
# ==========================================

def process_event(event):

    recent_events.append(event)

    log("\n" + "=" * 55)
    log("NEW EVENT RECEIVED")

    log("Username: " + event["username"])
    log("Source IP: " + event["source_ip"])
    log("Event: " + event["event"])

    events = list(recent_events)

    alerts = detect_for_event(
        events,
        event
    )

    new_count = 0

    for alert in alerts:

        fingerprint = create_fingerprint(
            alert,
            event
        )

        if fingerprint in seen_alerts:
            continue

        evidence = get_relevant_evidence(
            alert,
            events,
            event
        )

        if not evidence:
            continue

        saved = queue_incident(
            fingerprint,
            alert,
            evidence
        )

        seen_alerts.add(fingerprint)

        if saved:

            new_count += 1

            log("\nSECURITY ALERT")

            log(
                json.dumps(
                    alert,
                    indent=2
                )
            )

            log(
                "Verified evidence events: "
                + str(len(evidence))
            )

    if new_count:

        log(
            "\nNew incidents: "
            + str(new_count)
        )


# ==========================================
# RESTORE PENDING INVESTIGATIONS
# ==========================================

def restore_pending_investigations():

    pending = get_pending_incidents(
        limit=50
    )

    restored = 0

    for incident in pending:

        try:

            alert = json.loads(
                incident["alert_data"]
            )

            evidence = json.loads(
                incident["evidence"]
            )

            if not evidence_is_sufficient(
                alert,
                evidence
            ):

                raise ValueError(
                    "Stored evidence failed verification."
                )

            investigation_queue.put({

                "fingerprint": incident["fingerprint"],

                "alert": alert,

                "evidence": evidence

            })

            restored += 1

        except Exception as error:

            mark_investigation_failed(
                incident["fingerprint"],
                error
            )

            log(
                "Recovery rejected for incident "
                + str(incident["id"])
                + ": "
                + str(error)
            )

    log(
        "Previous investigations restored: "
        + str(restored)
    )


# ==========================================
# LOAD HISTORICAL EVENTS
# ==========================================

def load_historical_events(file):

    log("\nLoading historical events...")

    count = 0

    for line_number, line in enumerate(
        file,
        start=1
    ):

        if not line.strip():
            continue

        try:

            event = parse_event(line)

            recent_events.append(event)

            count += 1

            alerts = detect_for_event(
                list(recent_events),
                event
            )

            for alert in alerts:

                fingerprint = create_fingerprint(
                    alert,
                    event
                )

                seen_alerts.add(fingerprint)

        except (
            ValueError,
            TypeError,
            KeyError,
            json.JSONDecodeError
        ) as error:

            log(
                f"Skipping historical line "
                f"{line_number}: {error}"
            )

    log(
        "Historical events loaded: "
        + str(count)
    )


# ==========================================
# MAIN
# ==========================================

def main():

    print("=" * 55)
    print("       AI-POWERED SECURITY MONITOR")
    print("=" * 55)

    initialise_database()

    if not LOG_FILE.exists():

        print("Log file not found:", LOG_FILE)

        return

    worker = None

    try:

        with open(
            LOG_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            load_historical_events(file)

            restore_pending_investigations()

            worker = threading.Thread(
                target=investigation_worker,
                daemon=True
            )

            worker.start()

            # Start monitoring from the end of the existing log.
            file.seek(0, 2)

            print("\nQwen model:", MODEL)

            print("Database: security_incidents.db")

            print("Report version: v3")

            print("Detection window:", TIME_WINDOW_MINUTES, "minutes")

            print("Maximum investigation retries:",
                  MAX_INVESTIGATION_RETRIES)

            print("Background AI worker: ENABLED")

            print("\nWaiting for new security events...")

            print("Press Ctrl + C to stop.")

            while True:

                line = file.readline()

                if not line:

                    time.sleep(POLL_INTERVAL)

                    continue

                if not line.strip():
                    continue

                try:

                    event = parse_event(line)

                    process_event(event)

                except (
                    ValueError,
                    TypeError,
                    KeyError,
                    json.JSONDecodeError
                ) as error:

                    log(
                        "Invalid new event: "
                        + str(error)
                    )

    except KeyboardInterrupt:

        print("\nStopping security monitor...")

    finally:

        stop_worker.set()

        if worker is not None:

            print(
                "Waiting for queued investigations..."
            )

            worker.join(timeout=300)

            if worker.is_alive():

                print(
                    "Worker is still active. "
                    "Unfinished investigations can be recovered "
                    "after restarting."
                )

            else:

                print("Background worker stopped.")

        print("Security monitoring stopped.")


if __name__ == "__main__":

    main()
