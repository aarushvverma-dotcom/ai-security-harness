"""Validation and normalisation of untrusted authentication records."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

FAILED = "login_failed"
SUCCESS = "login_success"
EVENT_TYPES = (FAILED, SUCCESS)
MAX_LINE_BYTES = 16_384
MAX_USERNAME = 256


class EventError(ValueError):
    """The record cannot be accepted as an authentication event."""


@dataclass(frozen=True)
class Event:
    event_id: str
    time: datetime          # always UTC
    timestamp: str          # exactly as supplied
    offset_assumed: bool    # True when the source gave no UTC offset
    username: str
    source_ip: str
    event: str
    record_id: str | None = None   # identifier supplied by the log source, if any

    def as_record(self) -> dict:
        extra = {} if self.record_id is None else {"record_id": self.record_id}
        return extra | {"event_id": self.event_id, "timestamp": self.timestamp,
                "timestamp_utc": self.time.isoformat(), "offset_assumed": self.offset_assumed,
                "username": self.username, "source_ip": self.source_ip, "event": self.event}


def parse_timestamp(value, naive_zone: str = "UTC") -> tuple[datetime, bool]:
    """Return (UTC datetime, whether the offset had to be assumed)."""
    if not isinstance(value, str) or not value.strip():
        raise EventError("Invalid timestamp")
    try:
        parsed = datetime.fromisoformat(value.strip())
        assumed = parsed.tzinfo is None
        if assumed:
            parsed = parsed.replace(tzinfo=ZoneInfo(naive_zone))
        return parsed.astimezone(timezone.utc), assumed
    except (ValueError, OverflowError) as error:
        raise EventError(f"Malformed timestamp: {value[:64]!r}") from error


def normalise_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as error:
        raise EventError(f"Invalid source IP: {value[:64]!r}") from error
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def parse_record(record, naive_zone: str = "UTC") -> Event:
    """Validate one record. Unknown extra fields are ignored, never forwarded."""
    if not isinstance(record, dict):
        raise EventError("Event must be a JSON object")
    for field in ("timestamp", "username", "source_ip", "event"):
        value = record.get(field)
        if not isinstance(value, str) or not value.strip():
            raise EventError(f"Missing or invalid field: {field}")
    if record["event"] not in EVENT_TYPES:
        raise EventError("Unknown authentication event type")
    username = record["username"].strip()
    if len(username) > MAX_USERNAME:
        raise EventError(f"Username exceeds {MAX_USERNAME} characters")
    try:
        username.encode("utf-8")
    except UnicodeEncodeError as error:
        raise EventError("Username is not valid Unicode text") from error
    when, assumed = parse_timestamp(record["timestamp"], naive_zone)
    source_ip = normalise_ip(record["source_ip"])
    # Identity comes from the content. A log source that can emit identical
    # records for distinct events should supply its own record_id.
    record_id = record.get("record_id")
    if record_id is not None and not isinstance(record_id, (str, int)):
        raise EventError("record_id must be a string or integer")
    record_id = None if record_id is None else str(record_id)[:256]
    identity = json.dumps([when.isoformat(), username, source_ip, record["event"], record_id])
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    return Event("ev_" + digest[:24], when, record["timestamp"].strip(), assumed,
                 username, source_ip, record["event"], record_id)


def parse_line(line: str | bytes, naive_zone: str = "UTC") -> Event:
    if len(line) > MAX_LINE_BYTES:
        raise EventError("Log line exceeds the size limit")
    try:
        if isinstance(line, bytes):
            line = line.decode("utf-8-sig")
        record = json.loads(line)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise EventError(f"Malformed JSON record: {type(error).__name__}") from error
    return parse_record(record, naive_zone)
