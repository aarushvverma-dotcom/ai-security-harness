"""Independent evidence verification.

Deliberately does not call the detection engine: it re-derives every claim from
the evidence records alone and fails closed. "Verified" means *the detection
rule holds for these records*. It never means that an attack is confirmed.
"""
from __future__ import annotations

from collections import Counter

from .config import DetectionConfig
from .detection import (ALERT_TYPES, BRUTE_FORCE, DISTRIBUTED, OFF_HOURS, SPRAYING,
                        SUCCESS_AFTER_FAILURES)
from .events import FAILED, SUCCESS, Event, EventError, parse_record

LIMITATION = ("Verification means the detection rule holds for the supplied log records. "
              "It does not establish malicious intent or account compromise.")


class EvidenceError(ValueError):
    """The evidence does not support the alert. Permanent: never retried."""


def _require(condition, message: str):
    if not condition:
        raise EvidenceError(message)


def _claim(alert: dict, name: str, actual):
    """Alert metadata is optional, but it may never contradict the evidence."""
    if name in alert:
        _require(alert[name] == actual,
                 f"Alert metadata '{name}' does not match the evidence")


def verify(alert: dict, evidence: list, config: DetectionConfig) -> dict:
    """Return the verified facts, or raise EvidenceError."""
    _require(isinstance(alert, dict), "Alert must be an object")
    kind = alert.get("type")
    _require(isinstance(kind, str) and kind in ALERT_TYPES, "Unsupported alert type")
    _require(isinstance(evidence, list) and evidence, "Evidence is empty")

    unique: dict[str, Event] = {}
    for record in evidence:
        try:
            event = parse_record(record, config.naive_timestamp_timezone)
        except EventError as error:
            raise EvidenceError(f"Invalid evidence record: {error}") from error
        supplied = record.get("event_id")
        if supplied is not None:
            _require(supplied == event.event_id, "Evidence record does not match its event ID")
        unique[event.event_id] = event
    events = sorted(unique.values(), key=lambda e: (e.time, e.event == SUCCESS, e.event_id))

    trigger = events[-1]
    claimed_trigger = alert.get("trigger_event_id")
    if claimed_trigger is not None:
        _require(claimed_trigger == trigger.event_id,
                 "The triggering event is missing or is not the final evidence event")
    if "time_window_minutes" in alert:
        _require(alert["time_window_minutes"] == config.window_minutes,
                 "Alert was raised with a different detection window")
    _require(trigger.time - events[0].time <= config.window,
             "Evidence extends beyond the detection window")

    users = sorted({e.username for e in events})
    ips = sorted({e.source_ip for e in events})
    counts = Counter(e.event for e in events)
    failures, successes = counts[FAILED], counts[SUCCESS]

    # Scope: one foreign record is enough to reject the whole evidence set.
    if kind in (BRUTE_FORCE, SUCCESS_AFTER_FAILURES, OFF_HOURS):
        _require(users == [alert.get("username")], "Evidence contains a different account")
        _require(ips == [alert.get("source_ip")], "Evidence contains a different source IP")
    elif kind == SPRAYING:
        _require(ips == [alert.get("source_ip")], "Evidence contains a different source IP")
        _claim(alert, "accounts", users)
        _claim(alert, "accounts_targeted", len(users))
    else:
        _require(users == [alert.get("username")], "Evidence contains a different account")
        _claim(alert, "source_ips", ips)

    if kind in (BRUTE_FORCE, SPRAYING, DISTRIBUTED):
        _require(successes == 0, "Evidence contains events outside the rule's scope")
        _claim(alert, "failed_attempts", failures)
    if kind == BRUTE_FORCE:
        _require(failures >= config.brute_force_failures, "Brute-force threshold not satisfied")
        rule = (f"At least {config.brute_force_failures} failed logins for one account from one "
                f"source IP within {config.window_minutes} minutes")
    elif kind == SPRAYING:
        _require(len(users) >= config.spray_accounts, "Password-spraying threshold not satisfied")
        rule = (f"Failed logins for at least {config.spray_accounts} accounts from one source IP "
                f"within {config.window_minutes} minutes")
    elif kind == DISTRIBUTED:
        _require(failures >= config.distributed_failures and len(ips) >= config.distributed_ips,
                 "Distributed brute-force thresholds not satisfied")
        rule = (f"At least {config.distributed_failures} failed logins for one account from at "
                f"least {config.distributed_ips} source IPs within {config.window_minutes} minutes")
    elif kind == SUCCESS_AFTER_FAILURES:
        _require(trigger.event == SUCCESS, "Matching successful login not found")
        _require(successes == 1, "An intermediate successful login resets the failure sequence")
        _require(all(e.time < trigger.time for e in events[:-1]),
                 "Failures do not strictly precede the successful login")
        _require(failures >= config.success_after_failures,
                 "Success-after-failures threshold not satisfied")
        _claim(alert, "previous_failures", failures)
        rule = (f"At least {config.success_after_failures} failed logins followed by a successful "
                f"login for the same account and source IP within {config.window_minutes} minutes")
    else:
        _require(len(events) == 1 and successes == 1,
                 "Off-hours evidence must be exactly one successful login")
        _claim(alert, "timestamp", trigger.timestamp)
        _claim(alert, "business_timezone", config.business_timezone)
        _require(config.is_off_hours(trigger.time),
                 "Login occurred within configured business hours")
        rule = (f"Successful login outside {config.business_start:%H:%M}-"
                f"{config.business_end:%H:%M} {config.business_timezone}")

    timeline = [{"evidence_id": f"E{i:03}", "event_id": e.event_id,
                 "timestamp_utc": e.time.isoformat(), "timestamp_source": e.timestamp,
                 "offset_assumed": e.offset_assumed, "username": e.username,
                 "source_ip": e.source_ip, "event": e.event}
                for i, e in enumerate(events, 1)]
    return {
        "alert_type": kind, "rule": rule, "limitation": LIMITATION,
        "event_count": len(events), "failed_login_count": failures,
        "successful_login_count": successes, "accounts": users, "source_ips": ips,
        "first_event_utc": timeline[0]["timestamp_utc"],
        "last_event_utc": timeline[-1]["timestamp_utc"],
        "trigger_evidence_id": timeline[-1]["evidence_id"],
        "trigger_inferred": claimed_trigger is None,
        "offsets_assumed": sum(e.offset_assumed for e in events),
        "naive_timestamp_timezone": config.naive_timestamp_timezone,
        "timeline": timeline,
    }
