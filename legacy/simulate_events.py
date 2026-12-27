
import json
import time

from datetime import datetime, timedelta
from pathlib import Path

LOG_FILE = Path("logs/auth_logs.jsonl")

SOURCE_IP = "203.0.113.50"
USERNAME = "test_admin"


def generate_event(timestamp, event_type):

    return {
        "timestamp": timestamp.isoformat(timespec="seconds"),
        "username": USERNAME,
        "source_ip": SOURCE_IP,
        "event": event_type
    }


def main():

    print("Simulating company authentication events...")

    start_time = datetime.now()

    with open(LOG_FILE, "a", encoding="utf-8") as file:

        for attempt in range(5):

            event = generate_event(
                start_time + timedelta(seconds=attempt * 2),
                "login_failed"
            )

            file.write(json.dumps(event) + "\n")
            file.flush()

            print(
                f"Generated failed login: "
                f"{event['username']} from {event['source_ip']}"
            )

            time.sleep(1)

        success_event = generate_event(
            start_time + timedelta(seconds=10),
            "login_success"
        )

        file.write(json.dumps(success_event) + "\n")
        file.flush()

        print("\nGenerated successful login.")

    print("\nSimulation complete.")


if __name__ == "__main__":
    main()
