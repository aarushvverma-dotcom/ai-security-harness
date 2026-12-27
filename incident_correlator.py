
from log_analyzer import (
    load_logs,
    detect_brute_force,
    detect_password_spraying,
    detect_distributed_brute_force,
    detect_success_after_failures,
    detect_off_hours_logins
)


def collect_alerts(events):

    detectors = [
        detect_brute_force,
        detect_password_spraying,
        detect_distributed_brute_force,
        detect_success_after_failures,
        detect_off_hours_logins
    ]

    alerts = []

    for detector in detectors:
        alerts.extend(detector(events))

    return alerts


def correlate_alerts(alerts):

    incidents = {}

    for alert in alerts:

        username = alert.get("username")

        if username is None:
            username = ",".join(alert.get("accounts", []))

        key = username or alert.get("source_ip", "unknown")

        if key not in incidents:

            incidents[key] = {
                "incident_id": f"INC-{len(incidents) + 1:03d}",
                "related_account": key,
                "alerts": []
            }

        incidents[key]["alerts"].append(alert)

    return list(incidents.values())


def main():

    print("=" * 50)
    print("       SECURITY INCIDENT CORRELATOR")
    print("=" * 50)

    events = load_logs()

    alerts = collect_alerts(events)

    incidents = correlate_alerts(alerts)

    print(f"\nEvents analysed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")
    print(f"Incident groups: {len(incidents)}")

    for incident in incidents:

        print("\n" + "-" * 40)

        print("Incident:", incident["incident_id"])
        print("Related account:", incident["related_account"])

        for alert in incident["alerts"]:

            print(" -", alert["type"])

    return incidents


if __name__ == "__main__":
    main()
