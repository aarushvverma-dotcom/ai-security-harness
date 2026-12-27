import json
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from soc_harness.config import AIConfig, DetectionConfig, Settings
from soc_harness.events import FAILED, SUCCESS, parse_record
from soc_harness.ollama import ModelUnavailable
from soc_harness.storage import Store

BASE = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)      # 14:00 in Asia/Dubai
CONFIG = DetectionConfig()
GOOD = {
    "possible_explanations": [{"hypothesis": "ACCOUNT_1 may be the target of password guessing.",
                               "evidence_ids": ["E001"]}],
    "alternative_explanations": [{"hypothesis": "A user might have mistyped a password.",
                                  "evidence_ids": []}],
    "risk_considerations": ["Risk is higher if the account can reach sensitive data."],
    "recommended_investigation": ["Ask the account owner whether the attempts were theirs."],
    "missing_information": ["The logs do not show which device was used."],
}


def event(seconds, user="alice", ip="192.0.2.10", kind=FAILED, **extra):
    return parse_record({"timestamp": (BASE + timedelta(seconds=seconds)).isoformat(),
                         "username": user, "source_ip": ip, "event": kind, **extra})


def record(seconds, user="alice", ip="192.0.2.10", kind=FAILED):
    return {"timestamp": (BASE + timedelta(seconds=seconds)).isoformat(),
            "username": user, "source_ip": ip, "event": kind}


def brute(start=0, count=5, **who):
    return [event(start + i * 10, **who) for i in range(count)]


class Clock:
    def __init__(self):
        self.now = BASE

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


class FakeClient:
    """Scripted model. Each reply is a dict/str to return or an exception to raise."""

    def __init__(self, *replies):
        self.replies, self.calls, self.available = list(replies), [], True

    def health(self):
        return {"available": self.available, "detail": "fake"}

    def chat(self, messages, schema=None, output_tokens=None):
        self.calls.append((messages, schema))
        reply = self.replies.pop(0) if self.replies else GOOD
        if callable(reply):
            reply = reply()
        if isinstance(reply, Exception):
            raise reply
        return reply if isinstance(reply, str) else json.dumps(reply), {"seconds": 0}

    def embed(self, texts):
        raise ModelUnavailable("no embeddings in tests")


class TempCase(unittest.TestCase):
    """Isolated database, log and report folder. Never touches project data."""

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="harness-test-"))
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.settings = Settings(
            database=self.folder / "t.db", log_file=self.folder / "auth.jsonl",
            reports=self.folder / "reports", knowledge=self.folder / "knowledge",
            knowledge_cache=self.folder / "vectors.db",
            ai=AIConfig(shutdown_grace_seconds=0.3))
        (self.folder / "knowledge").mkdir()
        self.clock = Clock()

    def store(self, **options):
        return Store(self.settings.database, CONFIG, clock=self.clock, **options)

    def write(self, records, mode="a"):
        with open(self.settings.log_file, mode, encoding="utf-8", newline="\n") as file:
            for item in records:
                file.write((item if isinstance(item, str) else json.dumps(item)) + "\n")


__all__ = [name for name in dir() if not name.startswith("_")]
