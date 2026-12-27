
import ipaddress
from datetime import datetime, timedelta, timezone, time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


# ==========================================
# CONFIGURATION
# ==========================================

FAILED_LOGIN_THRESHOLD = 5
TIME_WINDOW_MINUTES = 5

PASSWORD_SPRAY_ACCOUNT_THRESHOLD = 3
DISTRIBUTED_IP_THRESHOLD = 3
SUCCESS_THRESHOLD = 3

BUSINESS_TIMEZONE = "UTC"
BUSINESS_START = time(7, 0)
BUSINESS_END = time(20, 0)

SUPPORTED_ALERTS = {
    "POSSIBLE_BRUTE_FORCE",
    "POSSIBLE_PASSWORD_SPRAYING",
    "POSSIBLE_DISTRIBUTED_BRUTE_FORCE",
    "SUCCESS_AFTER_REPEATED_FAILURES",
    "OFF_HOURS_SUCCESSFUL_LOGIN"
}


# ==========================================
# TIMESTAMP NORMALIZATION
# ==========================================

def parse_timestamp(value):

    if not isinstance(value, str) or not value.strip():
        raise ValueError("Invalid timestamp.")

    if value.endswith("Z"):
        value = value[:-1] + "+00:00"

    parsed = datetime.fromisoformat(value)

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


# ==========================================
# VALIDATE EVIDENCE
# ==========================================

def validate_evidence(alert, evidence):

    if not isinstance(alert, dict):
        raise ValueError("Alert must be an object.")

    alert_type = alert.get("type")

    if alert_type not in SUPPORTED_ALERTS:
        raise ValueError("Unsupported alert type.")

    if not isinstance(evidence, list) or not evidence:
        raise ValueError("Evidence is empty.")

    normalized = []

    for event in evidence:

        if not isinstance(event, dict):
            raise ValueError("Invalid evidence record.")

        required = [
            "timestamp",
            "username",
            "source_ip",
            "event"
        ]

        for field in required:

            value = event.get(field)

            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Missing or invalid evidence field: {field}"
                )

        if event["event"] not in [
            "login_failed",
            "login_success"
        ]:
            raise ValueError("Invalid authentication event.")

        try:
            source_ip = str(
                ipaddress.ip_address(event["source_ip"])
            )
        except ValueError:
            raise ValueError("Invalid source IP in evidence.")

        normalized.append({

            "timestamp": event["timestamp"],

            "parsed_time": parse_timestamp(
                event["timestamp"]
            ),

            "username": event["username"],

            "source_ip": source_ip,

            "event": event["event"]

        })

    normalized.sort(
        key=lambda item: item["parsed_time"]
    )

    return normalized


# ==========================================
# SLIDING WINDOW HELPERS
# ==========================================

def get_window(events, end_time):

    start_time = end_time - timedelta(
        minutes=TIME_WINDOW_MINUTES
    )

    return [
        event for event in events

        if (
            start_time <= event["parsed_time"] <= end_time
        )
    ]


def find_threshold_window(events, threshold):

    ordered = sorted(
        events,
        key=lambda item: item["parsed_time"]
    )

    for current in ordered:

        recent = get_window(
            ordered,
            current["parsed_time"]
        )

        if len(recent) >= threshold:
            return recent

    return []


# ==========================================
# VERIFY ALERT AGAINST EVIDENCE
# ==========================================

def verify_alert(alert, events):

    alert_type = alert["type"]

    failures = [
        event for event in events
        if event["event"] == "login_failed"
    ]

    successes = [
        event for event in events
        if event["event"] == "login_success"
    ]

    matched = []

    # --------------------------------------
    # 1. BRUTE FORCE
    # --------------------------------------

    if alert_type == "POSSIBLE_BRUTE_FORCE":

        username = alert.get("username")
        source_ip = alert.get("source_ip")

        relevant = [
            event for event in failures

            if (
                event["username"] == username
                and event["source_ip"] == source_ip
            )
        ]

        matched = find_threshold_window(
            relevant,
            FAILED_LOGIN_THRESHOLD
        )

        if not matched:
            raise ValueError(
                "Brute-force threshold not satisfied "
                "within the five-minute window."
            )

    # --------------------------------------
    # 2. PASSWORD SPRAYING
    # --------------------------------------

    elif alert_type == "POSSIBLE_PASSWORD_SPRAYING":

        source_ip = alert.get("source_ip")

        relevant = [
            event for event in failures
            if event["source_ip"] == source_ip
        ]

        ordered = sorted(
            relevant,
            key=lambda item: item["parsed_time"]
        )

        for current in ordered:

            recent = get_window(
                ordered,
                current["parsed_time"]
            )

            accounts = {
                event["username"]
                for event in recent
            }

            if len(accounts) >= PASSWORD_SPRAY_ACCOUNT_THRESHOLD:

                matched = recent
                break

        if not matched:
            raise ValueError(
                "Password-spraying threshold not satisfied "
                "within the five-minute window."
            )

    # --------------------------------------
    # 3. DISTRIBUTED BRUTE FORCE
    # --------------------------------------

    elif alert_type == "POSSIBLE_DISTRIBUTED_BRUTE_FORCE":

        username = alert.get("username")

        relevant = [
            event for event in failures
            if event["username"] == username
        ]

        ordered = sorted(
            relevant,
            key=lambda item: item["parsed_time"]
        )

        for current in ordered:

            recent = get_window(
                ordered,
                current["parsed_time"]
            )

            unique_ips = {
                event["source_ip"]
                for event in recent
            }

            if (
                len(recent) >= FAILED_LOGIN_THRESHOLD
                and len(unique_ips) >= DISTRIBUTED_IP_THRESHOLD
            ):

                matched = recent
                break

        if not matched:
            raise ValueError(
                "Distributed brute-force thresholds not satisfied "
                "within the five-minute window."
            )

    # --------------------------------------
    # 4. SUCCESS AFTER REPEATED FAILURES
    # --------------------------------------

    elif alert_type == "SUCCESS_AFTER_REPEATED_FAILURES":

        username = alert.get("username")
        source_ip = alert.get("source_ip")

        relevant_successes = [
            event for event in successes

            if (
                event["username"] == username
                and event["source_ip"] == source_ip
            )
        ]

        if not relevant_successes:
            raise ValueError("Matching successful login not found.")

        for success in relevant_successes:

            start = (
                success["parsed_time"]
                - timedelta(minutes=TIME_WINDOW_MINUTES)
            )

            previous = [
                event for event in failures

                if (
                    event["username"] == username
                    and event["source_ip"] == source_ip
                    and start <= event["parsed_time"]
                    < success["parsed_time"]
                )
            ]

            if len(previous) >= SUCCESS_THRESHOLD:

                matched = previous + [success]
                break

        if not matched:
            raise ValueError(
                "Success-after-failures threshold not satisfied."
            )

    # --------------------------------------
    # 5. OFF-HOURS LOGIN
    # --------------------------------------

    elif alert_type == "OFF_HOURS_SUCCESSFUL_LOGIN":

        username = alert.get("username")
        source_ip = alert.get("source_ip")
        timestamp = alert.get("timestamp")

        relevant = [
            event for event in successes

            if (
                event["username"] == username
                and event["source_ip"] == source_ip
                and event["timestamp"] == timestamp
            )
        ]

        if not relevant:
            raise ValueError("Matching successful login not found.")

        timezone_name = alert.get(
            "business_timezone",
            BUSINESS_TIMEZONE
        )

        try:
            business_timezone = ZoneInfo(timezone_name)
        except ZoneInfoNotFoundError:
            raise ValueError("Unknown business timezone.")

        login_time = (
            relevant[0]["parsed_time"]
            .astimezone(business_timezone)
            .time()
        )

        login_time = login_time.replace(tzinfo=None)

        if BUSINESS_START <= login_time < BUSINESS_END:
            raise ValueError(
                "Login occurred within configured business hours."
            )

        matched = relevant

    return matched


# ==========================================
# BUILD VERIFIED FACTS
# ==========================================

def build_verified_facts(alert, evidence):

    events = validate_evidence(
        alert,
        evidence
    )

    matched_events = verify_alert(
        alert,
        events
    )

    failures = [
        event for event in matched_events
        if event["event"] == "login_failed"
    ]

    successes = [
        event for event in matched_events
        if event["event"] == "login_success"
    ]

    accounts = sorted({
        event["username"]
        for event in matched_events
    })

    source_ips = sorted({
        event["source_ip"]
        for event in matched_events
    })

    timeline = []

    for index, event in enumerate(
        matched_events,
        start=1
    ):

        timeline.append({

            "evidence_id": f"E{index:03}",

            "timestamp_utc": (
                event["parsed_time"].isoformat()
            ),

            "username": event["username"],

            "source_ip": event["source_ip"],

            "event": event["event"]

        })

    return {

        "verification": (
            "DETECTION_RULE_VERIFIED_AGAINST_SUPPLIED_EVENTS"
        ),

        "important_limitation": (
            "This verifies the detection rule against supplied "
            "logs. It does not independently prove malicious intent "
            "or account compromise."
        ),

        "alert_type": alert["type"],

        "event_count": len(matched_events),

        "failed_login_count": len(failures),

        "successful_login_count": len(successes),

        "accounts": accounts,

        "source_ips": source_ips,

        "first_event_utc": timeline[0]["timestamp_utc"],

        "last_event_utc": timeline[-1]["timestamp_utc"],

        "timeline": timeline

    }


# ==========================================
# GENERATE VERIFIED REPORT
# ==========================================

def generate_verified_report(alert, evidence):

    facts = build_verified_facts(
        alert,
        evidence
    )

    report = []

    report.append("# Security Incident Report")

    report.append("")

    report.append("## Verification")

    report.append(
        "**Status:** Detection rule verified against supplied events."
    )

    report.append("")

    report.append(
        "**Limitation:** This does not prove malicious intent "
        "or account compromise."
    )

    report.append("")

    report.append("## Alert")

    report.append(
        f"- Type: {facts['alert_type']}"
    )

    report.append(
        f"- Accounts: {', '.join(facts['accounts'])}"
    )

    report.append(
        f"- Source IPs: {', '.join(facts['source_ips'])}"
    )

    report.append("")

    report.append("## Verified Observations")

    report.append(
        f"- Relevant events: {facts['event_count']}"
    )

    report.append(
        f"- Failed logins: {facts['failed_login_count']}"
    )

    report.append(
        f"- Successful logins: {facts['successful_login_count']}"
    )

    report.append(
        f"- First event: {facts['first_event_utc']}"
    )

    report.append(
        f"- Last event: {facts['last_event_utc']}"
    )

    report.append("")

    report.append("## Evidence Timeline")

    for event in facts["timeline"]:

        report.append(
            f"- [{event['evidence_id']}] "
            f"{event['timestamp_utc']} | "
            f"{event['username']} | "
            f"{event['source_ip']} | "
            f"{event['event']}"
        )

    report.append("")

    report.append("## AI Interpretation")

    report.append(
        "Pending. No AI interpretation has been added yet."
    )

    return "\n".join(report), facts


if __name__ == "__main__":

    print("=" * 50)

    print("       EVIDENCE VERIFICATION ENGINE")

    print("=" * 50)

    print("\nSupported alert types:")

    for alert_type in sorted(SUPPORTED_ALERTS):

        print("-", alert_type)

    print("\nTime window:", TIME_WINDOW_MINUTES, "minutes")

    print("Brute-force threshold:", FAILED_LOGIN_THRESHOLD)

    print("\nEngine initialized.")
