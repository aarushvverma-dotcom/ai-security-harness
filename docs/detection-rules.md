# Detection rules

Defaults, all set in `harness.toml`. The window is five minutes, and both ends are inclusive.

| Rule | Condition | ATT&CK pattern it is consistent with |
|---|---|---|
| Possible brute force | 5 failures, one account, one source IP | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| Possible password spraying | Failures on 3 accounts from one source IP | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying |
| Possible distributed brute force | 5 failures on one account from 3 source IPs | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force |
| Success after repeated failures | 3 failures then a success, same account and source IP | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force |
| Off-hours login | Success outside 07:00 to 20:00 `Asia/Dubai` (start inclusive, end exclusive) | None: context, not a technique |

The mapping describes a pattern. It is never presented as a confirmed observation of the technique. Spraying in particular cannot be confirmed, because the logs do not record which password was tried.

## Details that affect results

- **Reset:** a successful login clears the earlier failures for that account and source.
- **Equal timestamps:** failures that share a success's timestamp are not counted, because their order is unknown.
- **Late events** are inserted at their own time and can complete a pattern.
- **Duplicates:** identical records count once. A source that can produce identical records for distinct events should send a `record_id`; otherwise several failures in the same second are counted as one.
- **Off-hours grouping:** logins by the same account and source within 60 minutes share one incident.
- **Memory limit:** the engine keeps the latest 10,000 events. A flood larger than that inside one window could push out relevant events.

## Timestamps without an offset

These are read as UTC and flagged everywhere they appear. For this project's original logs that reading is probably wrong: the old simulator wrote local time (UTC+4), so incidents 23 to 26 were recorded about four hours *before* their apparent event times. The stored records were not altered. The current simulator always writes an offset. If your source writes local time without one, set `naive_timestamp_timezone`.

## Severity

| Situation | Severity |
|---|---|
| Off-hours login | Low |
| Repeated failures without a success | Medium |
| The same at scale: 20 events, 10 accounts (spraying) or 10 sources (distributed) | High |
| Success after repeated failures | High |
| A configured privileged account is involved | One level higher |

These are judgement rules, not calibrated scores, so no percentages are shown. Detection confidence, potential impact and evidence completeness are reported separately, each with its reason. Privilege comes only from `privileged_accounts`, never from a name such as "admin". Once an analyst sets a severity, the rules no longer change it.

## Correlation

Two incidents are related if their activity is within 30 minutes **and** they share an account or a source IP. The link is *strong* when both match or they share evidence events, otherwise *weak*. Reasons are always shown, and incidents are never merged. Incidents whose evidence cannot be verified are not correlated.
