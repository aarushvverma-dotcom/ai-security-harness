"""Durable tailing of a JSONL authentication log.

The byte offset is committed in the same transaction as the incidents, so events
written while the monitor was down are processed once, and a crash cannot create
duplicates.
"""
from __future__ import annotations

import hashlib
import logging
import threading
import time

from .config import Settings
from .detection import Detection, DetectionEngine, EpisodeUpdate
from .events import MAX_LINE_BYTES, EventError, parse_line
from .storage import Store

log = logging.getLogger("harness.monitor")
READ_BYTES = 1_000_000
WARM_BYTES = 2_000_000
HEAD_BYTES = 1024


class LogMonitor:
    def __init__(self, settings: Settings, store: Store, from_start: bool = False):
        self.settings, self.store = settings, store
        self.path = settings.log_file
        self.source = str(self.path.resolve())
        self.engine = DetectionEngine(settings.detection)
        self.stop_event = threading.Event()
        self.accepted = self.rejected = 0
        self.offset = 0
        self._skip_line = False
        self._thread: threading.Thread | None = None
        self._head = (hashlib.sha256(b"").hexdigest(), 0)
        self._restore(from_start)

    # -- position --------------------------------------------------------
    def _head_of(self, length: int) -> str:
        with open(self.path, "rb") as file:
            return hashlib.sha256(file.read(length)).hexdigest()

    def _restore(self, from_start: bool):
        saved = self.store.checkpoint(self.source)
        if saved:
            self.offset = saved["offset"]
            self._head = (saved["head_hash"], saved["head_length"])
            if self._replaced():
                self._reset()
            else:
                self._warm_up()
        elif self.path.exists() and not from_start:
            # First run: existing content is history. It must not raise new incidents.
            with open(self.path, "rb") as file:
                data_end = file.seek(0, 2)
                while data_end:         # stop after the last complete line
                    start = max(0, data_end - 65536)
                    file.seek(start)
                    newline = file.read(data_end - start).rfind(b"\n")
                    if newline >= 0:
                        data_end = start + newline + 1
                        break
                    data_end = start
            self.offset = data_end
            self._warm_up()
            self.store.ingest([], [], [], self._checkpoint())
            log.info("First run: existing log content treated as history")

    def _warm_up(self):
        """Rebuild detection state from events before the offset, without alerts."""
        if not self.offset or not self.path.exists():
            return
        start = max(0, self.offset - WARM_BYTES)
        with open(self.path, "rb") as file:
            file.seek(start)
            data = file.read(self.offset - start)
        lines = data.split(b"\n")
        for line in lines[1:] if start else lines:
            if line.strip():
                try:
                    self.engine.process(parse_line(line, self.settings.detection.naive_timestamp_timezone))
                except EventError:
                    pass                # already reported when first read

    def _replaced(self) -> bool:
        """True if the file was truncated or rotated since the last read."""
        if not self.path.exists():
            return False                # possibly mid-rotation: wait for it
        if self.path.stat().st_size < self.offset:
            return True
        digest, length = self._head
        return bool(length) and self._head_of(length) != digest

    def _reset(self):
        log.warning("Log file was truncated or rotated; reading the new file from its start")
        self.offset, self._skip_line = 0, False
        self._head = (hashlib.sha256(b"").hexdigest(), 0)

    def _checkpoint(self) -> dict:
        if self._head[1] < min(self.offset, HEAD_BYTES):
            length = min(self.offset, HEAD_BYTES)
            self._head = (self._head_of(length), length)
        return {"source": self.source, "offset": self.offset,
                "head_hash": self._head[0], "head_length": self._head[1]}

    # -- reading ---------------------------------------------------------
    def poll(self) -> list[int]:
        """Process one bounded batch of new complete lines. Returns new incident IDs."""
        if self._replaced():
            self._reset()
        if not self.path.exists():
            return []
        with open(self.path, "rb") as file:
            file.seek(self.offset)
            data = file.read(READ_BYTES)
        if not data:
            return []
        end = data.rfind(b"\n") + 1
        if not end:
            if len(data) <= MAX_LINE_BYTES:
                return []               # partial write: wait for the newline
            self.offset += len(data)    # oversized line: discard through its newline
            if not self._skip_line:
                self.rejected += 1
                log.warning("Rejected a log line that exceeds the size limit")
            self._skip_line = True
            self.store.ingest([], [], [], self._checkpoint())
            return []
        lines = data[:end].split(b"\n")
        if self._skip_line:
            lines, self._skip_line = lines[1:], False
        events, detections, updates = [], [], []
        for line in lines:
            if not line.strip():
                continue
            try:
                event = parse_line(line, self.settings.detection.naive_timestamp_timezone)
            except EventError as error:
                self.rejected += 1
                log.warning("Rejected log record: %s", error)
                continue
            self.accepted += 1
            events.append(event)
            for item in self.engine.process(event):
                if isinstance(item, Detection):
                    detections.append(item)
                elif isinstance(item, EpisodeUpdate):
                    updates.append(item)
        self.offset += end
        created = self.store.ingest(events, detections, updates, self._checkpoint())
        for number in created:
            log.info("New incident %s", number)
        return created

    # -- lifecycle -------------------------------------------------------
    def _loop(self, interval: float):
        beat = 0.0
        state = "watching"
        while not self.stop_event.is_set():
            before = self.offset
            try:
                self.poll()
                state = "watching" if self.path.exists() else "waiting for log file"
            except Exception:
                # The checkpoint was not committed; rebuild memory from the database's view.
                log.exception("Monitor error; restoring from the last checkpoint")
                state = "error"
                self.stop_event.wait(2)
                self.engine = DetectionEngine(self.settings.detection)
                try:
                    self.offset, self._skip_line = 0, False
                    self._restore(True)
                except Exception:
                    log.exception("Restore failed; will retry")
            if time.monotonic() - beat > 5:
                try:
                    self.store.heartbeat("monitor", state,
                                         f"{self.accepted} accepted, {self.rejected} rejected")
                except Exception:
                    log.exception("Heartbeat failed")
                beat = time.monotonic()
            if self.offset == before:
                self.stop_event.wait(interval)

    def start(self, interval: float = 0.5):
        self._thread = threading.Thread(target=self._loop, args=(interval,), name="monitor", daemon=True)
        self._thread.start()

    def stop(self):
        self.stop_event.set()
        if self._thread:
            self._thread.join(15)
        self.store.heartbeat("monitor", "stopped")
