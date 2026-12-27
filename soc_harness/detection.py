"""Incremental, deterministic detection engine.

Each arriving event is evaluated only against the account / source-IP scopes it
belongs to, so an alert is always attributable to the event that caused it.
Threshold alerts open an *episode*; further activity in the same scope extends
that episode instead of raising another incident.
"""
from __future__ import annotations

import hashlib
import json
from bisect import bisect_left, bisect_right, insort
from collections import OrderedDict, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from .config import DetectionConfig
from .events import FAILED, SUCCESS, Event

BRUTE_FORCE = "POSSIBLE_BRUTE_FORCE"
SPRAYING = "POSSIBLE_PASSWORD_SPRAYING"
DISTRIBUTED = "POSSIBLE_DISTRIBUTED_BRUTE_FORCE"
SUCCESS_AFTER_FAILURES = "SUCCESS_AFTER_REPEATED_FAILURES"
OFF_HOURS = "OFF_HOURS_SUCCESSFUL_LOGIN"
ALERT_TYPES = (BRUTE_FORCE, SPRAYING, DISTRIBUTED, SUCCESS_AFTER_FAILURES, OFF_HOURS)


@dataclass(frozen=True)
class Detection:
    """A newly satisfied rule. `evidence[-1]` is always the trigger event."""
    fingerprint: str
    alert: dict
    evidence: tuple[Event, ...]

    @property
    def trigger(self) -> Event:
        return self.evidence[-1]


@dataclass(frozen=True)
class EpisodeUpdate:
    """More activity in an episode that already has an incident."""
    fingerprint: str
    event: Event


@dataclass
class _Episode:
    fingerprint: str
    first: datetime
    last: datetime


def _key(event: Event):
    # Failures sort before successes sharing a timestamp; ID makes ties stable.
    return (event.time, event.event == SUCCESS, event.event_id)


def fingerprint(alert_type: str, scope, trigger: Event) -> str:
    """Incident identity: rule + scope + trigger event. Never the clock."""
    material = json.dumps([alert_type, scope, trigger.event_id])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class DetectionEngine:
    def __init__(self, config: DetectionConfig):
        self.config = config
        self._arrivals: deque[Event] = deque()
        self._ids: set[str] = set()
        self._indexes: dict[tuple, list[Event]] = defaultdict(list)
        self._episodes: OrderedDict[tuple, list[_Episode]] = OrderedDict()

    def __len__(self):
        return len(self._arrivals)

    # -- state -----------------------------------------------------------
    @staticmethod
    def _scopes(event: Event):
        yield ("pair", event.source_ip, event.username)
        if event.event == FAILED:
            yield ("ip", event.source_ip)
            yield ("user", event.username)

    def _store(self, event: Event):
        self._arrivals.append(event)
        self._ids.add(event.event_id)
        for scope in self._scopes(event):
            insort(self._indexes[scope], event, key=_key)
        while len(self._arrivals) > self.config.max_tracked_events:
            old = self._arrivals.popleft()
            self._ids.discard(old.event_id)
            for scope in self._scopes(old):
                items = self._indexes[scope]
                del items[bisect_left(items, _key(old), key=_key)]
                if not items:
                    del self._indexes[scope]

    def _between(self, scope, start: datetime, end: datetime) -> list[Event]:
        items = self._indexes.get(scope, [])
        low = bisect_left(items, start, key=lambda item: item.time)
        high = bisect_right(items, end, key=lambda item: item.time)
        return items[low:high]

    # -- processing ------------------------------------------------------
    def process(self, event: Event) -> list[Detection | EpisodeUpdate]:
        if event.event_id in self._ids:
            return []           # duplicate ingestion must not inflate counts
        self._store(event)
        if event.event == FAILED:
            results = [self._threshold(BRUTE_FORCE, event),
                       self._threshold(SPRAYING, event),
                       self._threshold(DISTRIBUTED, event)]
            results += self._late_failure(event)
        else:
            results = [self._success_after_failures(event), self._off_hours(event)]
        return [result for result in results if result is not None]

    def _windows(self, scope, event: Event):
        """Windows containing `event`, one per possible final event.

        In-order input yields a single window ending at `event`. A late event
        can also complete windows that end at events already seen.
        """
        following = self._between(scope, event.time, event.time + self.config.window)
        for index, last in enumerate(following):
            if index + 1 < len(following) and following[index + 1].time == last.time:
                continue        # evaluate a shared timestamp once, with all its events
            yield [item for item in self._between(scope, last.time - self.config.window, last.time)
                   if item.event == FAILED]

    def _threshold(self, kind: str, event: Event):
        cfg = self.config
        scope = {BRUTE_FORCE: ("pair", event.source_ip, event.username),
                 SPRAYING: ("ip", event.source_ip),
                 DISTRIBUTED: ("user", event.username)}[kind]
        episode_key = (kind, *scope[1:])
        extended = self._extend(episode_key, event, cfg.window)
        if extended:
            return extended
        for window in self._windows(scope, event):
            users = sorted({item.username for item in window})
            ips = sorted({item.source_ip for item in window})
            alert = {"type": kind}
            if kind == BRUTE_FORCE and len(window) >= cfg.brute_force_failures:
                alert |= {"source_ip": event.source_ip, "username": event.username,
                          "failed_attempts": len(window)}
            elif kind == SPRAYING and len(users) >= cfg.spray_accounts:
                alert |= {"source_ip": event.source_ip, "accounts": users,
                          "accounts_targeted": len(users), "failed_attempts": len(window)}
            elif (kind == DISTRIBUTED and len(window) >= cfg.distributed_failures
                    and len(ips) >= cfg.distributed_ips):
                alert |= {"username": event.username, "source_ips": ips,
                          "failed_attempts": len(window)}
            else:
                continue
            detection = self._detection(alert, list(scope[1:]), window)
            self._remember(episode_key, _Episode(detection.fingerprint, window[0].time,
                                                 window[-1].time))
            return detection
        return None

    def _success_after_failures(self, event: Event):
        scope = ("pair", event.source_ip, event.username)
        window = [item for item in
                  self._between(scope, event.time - self.config.window, event.time)
                  if item.time < event.time]   # order within one timestamp is unknowable
        last_reset = max((item.time for item in window if item.event == SUCCESS), default=None)
        failures = [item for item in window if item.event == FAILED
                    and (last_reset is None or item.time > last_reset)]
        if len(failures) < self.config.success_after_failures:
            return None
        alert = {"type": SUCCESS_AFTER_FAILURES, "source_ip": event.source_ip,
                 "username": event.username, "previous_failures": len(failures)}
        result = self._detection(alert, list(scope[1:]), failures + [event])
        key = (SUCCESS_AFTER_FAILURES, event.event_id)
        if key in self._episodes:
            return None
        self._remember(key, _Episode(result.fingerprint, failures[0].time, event.time))
        return result

    def _late_failure(self, event: Event):
        """A late failure may complete the sequence before a success already seen."""
        scope = ("pair", event.source_ip, event.username)
        for item in self._between(scope, event.time, event.time + self.config.window):
            if item.event == SUCCESS and item.time > event.time:
                return [self._success_after_failures(item)]
        return []

    def _off_hours(self, event: Event):
        if not self.config.is_off_hours(event.time):
            return None
        alert = {"type": OFF_HOURS, "source_ip": event.source_ip, "username": event.username,
                 "timestamp": event.timestamp,
                 "business_timezone": self.config.business_timezone}
        key = (OFF_HOURS, event.source_ip, event.username)
        extended = self._extend(key, event, timedelta(minutes=self.config.off_hours_episode_minutes))
        if extended:
            return extended
        detection = self._detection(alert, [event.source_ip, event.username], [event])
        self._remember(key, _Episode(detection.fingerprint, event.time, event.time))
        return detection

    # -- helpers ---------------------------------------------------------
    def _detection(self, alert: dict, scope, evidence: list[Event]) -> Detection:
        trigger = evidence[-1]
        if alert["type"] != OFF_HOURS:
            alert["time_window_minutes"] = self.config.window_minutes
        alert["trigger_event_id"] = trigger.event_id
        return Detection(fingerprint(alert["type"], scope, trigger), alert, tuple(evidence))

    def _extend(self, key, event: Event, gap: timedelta) -> EpisodeUpdate | None:
        for episode in self._episodes.get(key, ()):
            if episode.first - gap <= event.time <= episode.last + gap:
                episode.first = min(episode.first, event.time)
                episode.last = max(episode.last, event.time)
                return EpisodeUpdate(episode.fingerprint, event)
        return None

    def _remember(self, key, episode: _Episode):
        self._episodes.setdefault(key, []).append(episode)
        self._episodes[key] = self._episodes[key][-20:]
        self._episodes.move_to_end(key)
        while len(self._episodes) > self.config.max_tracked_events:
            self._episodes.popitem(last=False)


def analyse(events, config: DetectionConfig) -> list[Detection]:
    """Batch analysis in time order; same engine as live monitoring."""
    engine = DetectionEngine(config)
    found = []
    for event in sorted(events, key=_key):
        found += [item for item in engine.process(event) if isinstance(item, Detection)]
    return found
