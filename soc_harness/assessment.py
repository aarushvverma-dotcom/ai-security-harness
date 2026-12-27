"""Transparent, rule-based assessment and incident correlation.

There are no scores or percentages here, because nothing has been calibrated.
Every output carries the reasons that produced it.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from .config import DetectionConfig
from .detection import BRUTE_FORCE, DISTRIBUTED, OFF_HOURS, SPRAYING, SUCCESS_AFTER_FAILURES

SEVERITIES = ("unclassified", "low", "medium", "high", "critical")
HIGH_VOLUME_FAILURES = 20
MANY_ACCOUNTS = 10
MANY_SOURCES = 10

# Techniques these patterns are *consistent with*. See docs/detection-rules.md.
ATTACK_MAPPING = {
    BRUTE_FORCE: ("T1110.001", "Brute Force: Password Guessing"),
    SPRAYING: ("T1110.003", "Brute Force: Password Spraying"),
    DISTRIBUTED: ("T1110", "Brute Force"),
    SUCCESS_AFTER_FAILURES: ("T1110", "Brute Force"),
}


def assess(facts: dict, config: DetectionConfig, episode_events: int | None = None) -> dict:
    kind = facts["alert_type"]
    observed = max(episode_events or 0, facts["event_count"])
    privileged = sorted(set(facts["accounts"]) & set(config.privileged_accounts))
    reasons = []

    if kind == OFF_HOURS:
        severity = "low"
        reasons.append("An off-hours login is contextual and often legitimate.")
    elif kind == SUCCESS_AFTER_FAILURES:
        severity = "high"
        reasons.append("Repeated failures were followed by a successful login, so access was obtained.")
    else:
        severity = "medium"
        reasons.append("Repeated failures matched the rule; the matched events contain no successful login.")
        large = {
            BRUTE_FORCE: observed >= HIGH_VOLUME_FAILURES,
            SPRAYING: len(facts["accounts"]) >= MANY_ACCOUNTS or observed >= HIGH_VOLUME_FAILURES,
            DISTRIBUTED: len(facts["source_ips"]) >= MANY_SOURCES or observed >= HIGH_VOLUME_FAILURES,
        }[kind]
        if large:
            severity = "high"
            reasons.append(f"Large scale: {observed} events, {len(facts['accounts'])} account(s), "
                           f"{len(facts['source_ips'])} source IP(s).")
    if privileged:
        severity = {"low": "medium", "medium": "high", "high": "critical"}[severity]
        reasons.append("Raised one level: a configured privileged account is involved.")
    else:
        reasons.append("No involved account is configured as privileged; names are not used to guess.")

    if kind == OFF_HOURS:
        confidence = ("low", "The rule is exact, but on its own it says little about misuse.")
    elif observed >= 2 * {BRUTE_FORCE: config.brute_force_failures,
                          SPRAYING: 2 * config.spray_accounts,
                          DISTRIBUTED: config.distributed_failures,
                          SUCCESS_AFTER_FAILURES: config.success_after_failures + 1}[kind]:
        confidence = ("high", "Activity is well above the detection threshold.")
    else:
        confidence = ("medium", "Activity meets the threshold without greatly exceeding it.")

    if privileged:
        impact = ("high", "A configured privileged account is involved.")
    elif facts["successful_login_count"]:
        impact = ("elevated", "At least one login succeeded.")
    elif len(facts["accounts"]) > 1:
        impact = ("elevated", "More than one account was targeted.")
    else:
        impact = ("limited", "One account was targeted and no matched login succeeded.")

    gaps = []
    if facts["offsets_assumed"]:
        gaps.append(f"{facts['offsets_assumed']} timestamp(s) had no UTC offset and were read as "
                    f"{facts['naive_timestamp_timezone']}.")
    if facts["trigger_inferred"]:
        gaps.append("The triggering event was inferred, because the original alert did not record it.")
    return {
        "severity": severity, "severity_reasons": reasons,
        "detection_confidence": confidence[0], "confidence_reason": confidence[1],
        "potential_impact": impact[0], "impact_reason": impact[1],
        "evidence_completeness": "partial" if gaps else "complete", "evidence_gaps": gaps,
    }


def relate(a: dict, b: dict, window_minutes: int) -> dict | None:
    """Explain how two incidents are related, or return None.

    Inputs need: accounts, source_ips, event_ids (collections), first, last (ISO).
    """
    if not (a["first"] and b["first"]):
        return None             # no verified time range: never guess
    a_first, a_last = map(datetime.fromisoformat, (a["first"], a["last"]))
    b_first, b_last = map(datetime.fromisoformat, (b["first"], b["last"]))
    gap = max(a_first, b_first) - min(a_last, b_last)
    if gap > timedelta(minutes=window_minutes):
        return None
    events = set(a["event_ids"]) & set(b["event_ids"])
    users = set(a["accounts"]) & set(b["accounts"])
    ips = set(a["source_ips"]) & set(b["source_ips"])
    if not (users or ips):
        return None
    reasons = []
    if events:
        reasons.append(f"{len(events)} shared evidence event(s)")
    if users:
        reasons.append("same account" if len(users) == 1 else f"{len(users)} shared accounts")
    if ips:
        reasons.append("same source IP" if len(ips) == 1 else f"{len(ips)} shared source IPs")
    minutes = max(gap.total_seconds(), 0) / 60
    reasons.append("overlapping activity" if minutes == 0 else f"{minutes:.0f} min apart")
    return {"strength": "strong" if events or (users and ips) else "weak", "reasons": reasons}
