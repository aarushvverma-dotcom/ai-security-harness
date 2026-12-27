
import json
import ipaddress

from collections import defaultdict
from datetime import datetime, timedelta, time, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


# ==========================================
# CONFIGURATION
# ==========================================

LOG_FILE = Path("logs/auth_logs.jsonl")

FAILED_LOGIN_THRESHOLD = 5
TIME_WINDOW_MINUTES = 5

PASSWORD_SPRAY_ACCOUNT_THRESHOLD = 3
DISTRIBUTED_IP_THRESHOLD = 3

SUCCESS_AFTER_FAILURE_THRESHOLD = 3

# Configure this to match the company's timezone.
# Examples: UTC, Asia/Dubai, America/New_York
BUSINESS_TIMEZONE = "Asia/Dubai"

BUSINESS_START = time(7, 0)
BUSINESS_END = time(20, 0)


# ==========================================
# TIMESTAMP HANDLING
# ==========================================

def parse_timestamp(timestamp):

    if not isinstance(timestamp, str) or not timestamp.strip():
        raise ValueError("Invalid timestamp.")

    timestamp = timestamp.strip()

    if timestamp.endswith("Z"):
        timestamp = timestamp[:-1] + "+00:00"

    parsed = datetime.fromisoformat(timestamp)

    # Assume UTC if no timezone was provided.
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def get_event_time(event):

    parsed = event.get("parsed_time")

    if isinstance(parsed, datetime):

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc)

    return parse_timestamp(event["timestamp"])


# ==========================================
# LOAD SECURITY LOGS
# ==========================================

def load_logs():

    events = []

    if not LOG_FILE.exists():

        print("Log file not found:", LOG_FILE)

        return events

    with open(
        LOG_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:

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

                    value = event.get(field)

                    if not isinstance(value, str) or not value.strip():

                        raise ValueError(
                            f"Missing or invalid field: {field}"
                        )

                if event["event"] not in [
                    "login_success",
                    "login_failed"
                ]:

                    raise ValueError("Unknown event type.")

                # Validate and normalize the IP address.
                event["source_ip"] = str(
                    ipaddress.ip_address(
                        event["source_ip"].strip()
                    )
                )

                event["username"] = event["username"].strip()

                event["parsed_time"] = parse_timestamp(
                    event["timestamp"]
                )

                events.append(event)

            except (
                json.JSONDecodeError,
                ValueError,
                TypeError
            ) as error:

                print(
                    f"Skipping invalid line {line_number}: {error}"
                )

    events.sort(
        key=get_event_time
    )

    return events


# ==========================================
# HELPER: GROUP EVENTS INTO TIME WINDOWS
# ==========================================

def get_recent_events(events, current_time):

    if current_time.tzinfo is None:

        current_time = current_time.replace(
            tzinfo=timezone.utc
        )

    current_time = current_time.astimezone(
        timezone.utc
    )

    window_start = current_time - timedelta(
        minutes=TIME_WINDOW_MINUTES
    )

    return [
        event
        for event in events

        if (
            window_start
            <= get_event_time(event)
            <= current_time
        )
    ]


# ==========================================
# HELPER: REMOVE DUPLICATE ALERTS
# ==========================================

def deduplicate_alerts(alerts):

    unique = {}

    for alert in alerts:

        key = json.dumps(
            alert,
            sort_keys=True
        )

        unique[key] = alert

    return list(unique.values())


# ==========================================
# DETECTION 1: BRUTE FORCE
# ==========================================

def detect_brute_force(events):

    alerts = []

    grouped = defaultdict(list)

    for event in events:

        if event["event"] == "login_failed":

            key = (
                event["source_ip"],
                event["username"]
            )

            grouped[key].append(event)

    for (source_ip, username), attempts in grouped.items():

        attempts.sort(
            key=get_event_time
        )

        for current in attempts:

            recent = get_recent_events(
                attempts,
                get_event_time(current)
            )

            if len(recent) >= FAILED_LOGIN_THRESHOLD:

                alerts.append({

                    "type": "POSSIBLE_BRUTE_FORCE",

                    "source_ip": source_ip,

                    "username": username,

                    "failed_attempts": len(recent),

                    "time_window_minutes": TIME_WINDOW_MINUTES

                })

                break

    return deduplicate_alerts(alerts)


# ==========================================
# DETECTION 2: PASSWORD SPRAYING PATTERN
# ==========================================

def detect_password_spraying(events):

    alerts = []

    grouped = defaultdict(list)

    for event in events:

        if event["event"] == "login_failed":

            grouped[event["source_ip"]].append(event)

    for source_ip, attempts in grouped.items():

        attempts.sort(
            key=get_event_time
        )

        for current in attempts:

            recent = get_recent_events(
                attempts,
                get_event_time(current)
            )

            accounts = sorted({

                event["username"]
                for event in recent

            })

            if len(accounts) >= PASSWORD_SPRAY_ACCOUNT_THRESHOLD:

                alerts.append({

                    "type": "POSSIBLE_PASSWORD_SPRAYING",

                    "source_ip": source_ip,

                    "accounts_targeted": len(accounts),

                    "accounts": accounts,

                    "time_window_minutes": TIME_WINDOW_MINUTES

                })

                break

    return deduplicate_alerts(alerts)


# ==========================================
# DETECTION 3: DISTRIBUTED BRUTE FORCE
# ==========================================

def detect_distributed_brute_force(events):

    alerts = []

    grouped = defaultdict(list)

    for event in events:

        if event["event"] == "login_failed":

            grouped[event["username"]].append(event)

    for username, attempts in grouped.items():

        attempts.sort(
            key=get_event_time
        )

        for current in attempts:

            recent = get_recent_events(
                attempts,
                get_event_time(current)
            )

            unique_ips = sorted({

                event["source_ip"]
                for event in recent

            })

            if (
                len(recent) >= FAILED_LOGIN_THRESHOLD
                and len(unique_ips) >= DISTRIBUTED_IP_THRESHOLD
            ):

                alerts.append({

                    "type": "POSSIBLE_DISTRIBUTED_BRUTE_FORCE",

                    "username": username,

                    "source_ips": unique_ips,

                    "failed_attempts": len(recent),

                    "time_window_minutes": TIME_WINDOW_MINUTES

                })

                break

    return deduplicate_alerts(alerts)


# ==========================================
# DETECTION 4: SUCCESS AFTER REPEATED FAILURES
# ==========================================

def detect_success_after_failures(events):

    alerts = []

    grouped = defaultdict(list)

    for event in events:

        key = (
            event["source_ip"],
            event["username"]
        )

        grouped[key].append(event)

    for (source_ip, username), account_events in grouped.items():

        account_events.sort(
            key=get_event_time
        )

        last_success_time = None

        for index, event in enumerate(account_events):

            if event["event"] != "login_success":
                continue

            success_time = get_event_time(event)

            window_start = (
                success_time
                - timedelta(minutes=TIME_WINDOW_MINUTES)
            )

            previous_failures = [

                previous

                for previous in account_events[:index]

                if (

                    previous["event"] == "login_failed"

                    and window_start <= get_event_time(previous)
                    < success_time

                    and (
                        last_success_time is None
                        or get_event_time(previous) > last_success_time
                    )

                )

            ]

            if len(previous_failures) >= SUCCESS_AFTER_FAILURE_THRESHOLD:

                alerts.append({

                    "type": "SUCCESS_AFTER_REPEATED_FAILURES",

                    "source_ip": source_ip,

                    "username": username,

                    "previous_failures": len(previous_failures)

                })

            # A successful login resets the previous failure sequence.
            last_success_time = success_time

    return deduplicate_alerts(alerts)


# ==========================================
# DETECTION 5: OFF-HOURS LOGIN
# ==========================================

def detect_off_hours_logins(events):

    alerts = []

    try:

        business_timezone = ZoneInfo(
            BUSINESS_TIMEZONE
        )

    except ZoneInfoNotFoundError:

        raise ValueError(
            f"Unknown business timezone: {BUSINESS_TIMEZONE}"
        )

    for event in events:

        if event["event"] != "login_success":
            continue

        login_time = (
            get_event_time(event)
            .astimezone(business_timezone)
            .time()
            .replace(tzinfo=None)
        )

        # Start time is inclusive; end time is exclusive.
        if not (
            BUSINESS_START <= login_time < BUSINESS_END
        ):

            alerts.append({

                "type": "OFF_HOURS_SUCCESSFUL_LOGIN",

                "username": event["username"],

                "source_ip": event["source_ip"],

                "timestamp": event["timestamp"],

                "business_timezone": BUSINESS_TIMEZONE

            })

    return deduplicate_alerts(alerts)


# ==========================================
# RUN ALL DETECTION ENGINES
# ==========================================

def analyse_events(events):

    detectors = [

        detect_brute_force,

        detect_password_spraying,

        detect_distributed_brute_force,

        detect_success_after_failures,

        detect_off_hours_logins

    ]

    all_alerts = []

    for detector in detectors:

        all_alerts.extend(
            detector(events)
        )

    return deduplicate_alerts(all_alerts)


# ==========================================
# MAIN ANALYSIS
# ==========================================

def main():

    print("=" * 55)

    print("       CYBERSECURITY LOG ANALYZER")

    print("=" * 55)

    print("\nBusiness timezone:", BUSINESS_TIMEZONE)

    events = load_logs()

    print("\nEvents loaded:", len(events))

    all_alerts = analyse_events(events)

    print("\nAlerts generated:", len(all_alerts))

    if not all_alerts:

        print("\nNo suspicious patterns detected.")

    else:

        print("\nSECURITY FINDINGS:")

        for number, alert in enumerate(all_alerts, start=1):

            print("\n" + "-" * 45)

            print(f"Alert #{number}")

            for key, value in alert.items():

                print(
                    f"{key.replace('_', ' ').title()}: {value}"
                )

    print("\nAnalysis complete.")


if __name__ == "__main__":

    main()
