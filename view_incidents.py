from incident_database import (
    initialise_database,
    get_incidents,
    get_database_summary
)


def main():

    initialise_database()

    incidents = get_incidents()
    summary = get_database_summary()

    print("=" * 60)
    print("          SECURITY INCIDENT MANAGEMENT")
    print("=" * 60)

    print("\nDATABASE OVERVIEW")

    print("Total incidents:", summary["total"])

    for status in [
        "pending",
        "running",
        "completed",
        "failed"
    ]:

        count = summary["investigations"].get(
            status,
            0
        )

        print(f"{status.title()} investigations: {count}")

    if not incidents:

        print("\nNo incidents recorded.")
        return

    for incident in incidents:

        print("\n" + "-" * 60)

        print("Incident ID:", incident["id"])
        print("Type:", incident["alert_type"])
        print("Severity:", incident["severity"])
        print("Username:", incident["username"])
        print("Source IP:", incident["source_ip"])

        print("Incident status:", incident["status"])

        print(
            "Investigation status:",
            incident["investigation_status"]
        )

        print("Created:", incident["created_at"])

        print(
            "Investigation attempts:",
            incident["investigation_attempts"]
        )

        version = incident.get(
            "report_version",
            "legacy"
        )

        print("Report version:", version)

        if version == "legacy" and incident["ai_report"]:

            print("\nWARNING: LEGACY REPORT")

            print(
                "This report predates the new evidence "
                "isolation safeguards."
            )

            print(
                "Do not treat its conclusions as independently "
                "verified."
            )

        if incident["investigation_status"] == "completed":

            print("\nAI INVESTIGATION:")

            print(incident["ai_report"])

        elif incident["investigation_status"] == "failed":

            print("\nAI INVESTIGATION FAILED:")

            print(incident["investigation_error"])

        elif incident["investigation_status"] == "running":

            print("\nAI investigation is currently running.")

        else:

            print("\nAI investigation is pending.")

    print("\n" + "=" * 60)
    print("END OF INCIDENT HISTORY")
    print("=" * 60)


if __name__ == "__main__":
    main()