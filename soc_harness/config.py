"""Authoritative configuration, loaded from harness.toml."""
from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field, replace
from datetime import time, timedelta
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class DetectionConfig:
    window_minutes: int = 5
    brute_force_failures: int = 5
    spray_accounts: int = 3
    distributed_failures: int = 5
    distributed_ips: int = 3
    success_after_failures: int = 3
    business_timezone: str = "Asia/Dubai"
    business_start: time = time(7, 0)
    business_end: time = time(20, 0)
    off_hours_episode_minutes: int = 60
    naive_timestamp_timezone: str = "UTC"
    privileged_accounts: tuple[str, ...] = ()
    max_tracked_events: int = 10_000

    def __post_init__(self):
        for name in ("window_minutes", "brute_force_failures", "spray_accounts",
                     "distributed_failures", "distributed_ips", "success_after_failures",
                     "off_hours_episode_minutes", "max_tracked_events"):
            if getattr(self, name) < 1:
                raise ValueError(f"detection.{name} must be at least 1")
        if self.business_start >= self.business_end:
            raise ValueError("business_start must be earlier than business_end")
        ZoneInfo(self.business_timezone)
        ZoneInfo(self.naive_timestamp_timezone)

    @property
    def window(self) -> timedelta:
        return timedelta(minutes=self.window_minutes)

    def is_off_hours(self, when) -> bool:
        local = when.astimezone(ZoneInfo(self.business_timezone)).time()
        return not self.business_start <= local < self.business_end


@dataclass(frozen=True)
class AIConfig:
    base_url: str = "http://127.0.0.1:11434"
    model: str = "qwen3:8b"
    embedding_model: str = "nomic-embed-text"
    context_tokens: int = 4096
    output_tokens: int = 900
    request_timeout_seconds: float = 180
    max_auto_attempts: int = 3
    backoff_seconds: tuple[int, ...] = (10, 60, 300)
    shutdown_grace_seconds: float = 45

    def __post_init__(self):
        parts = urlsplit(self.base_url)
        if parts.scheme != "http" or not is_loopback(parts.hostname or ""):
            raise ValueError("ai.base_url must be a loopback http URL (local-first policy)")
        if self.output_tokens >= self.context_tokens:
            raise ValueError("ai.output_tokens must be smaller than ai.context_tokens")

    def backoff_for(self, attempt: int) -> int:
        return self.backoff_seconds[min(max(attempt, 1), len(self.backoff_seconds)) - 1]


@dataclass(frozen=True)
class Settings:
    """Everything one running profile needs. Demo and live never share paths."""
    dataset: str = "live"
    database: Path = PROJECT_ROOT / "security_incidents.db"
    log_file: Path = PROJECT_ROOT / "logs" / "auth_logs.jsonl"
    reports: Path = PROJECT_ROOT / "reports"
    knowledge: Path = PROJECT_ROOT / "knowledge"
    knowledge_cache: Path = PROJECT_ROOT / "knowledge_index.db"
    host: str = "127.0.0.1"
    port: int = 8765
    correlation_minutes: int = 30
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    ai: AIConfig = field(default_factory=AIConfig)

    def __post_init__(self):
        if self.dataset not in ("live", "demo"):
            raise ValueError("dataset must be 'live' or 'demo'")
        if not is_loopback(self.host):
            raise ValueError("The dashboard only binds to loopback addresses")


def load_settings(profile: str = "live", path: Path | None = None) -> Settings:
    path = path or PROJECT_ROOT / "harness.toml"
    raw = tomllib.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    unknown = set(raw) - {"detection", "correlation", "ai", "dashboard"}
    if unknown:
        raise ValueError(f"Unknown configuration sections: {sorted(unknown)}")
    detection = dict(raw.get("detection", {}))
    for key in ("business_start", "business_end"):
        if key in detection:
            detection[key] = time.fromisoformat(detection[key])
    if "privileged_accounts" in detection:
        detection["privileged_accounts"] = tuple(detection["privileged_accounts"])
    ai = dict(raw.get("ai", {}))
    if "backoff_seconds" in ai:
        ai["backoff_seconds"] = tuple(ai["backoff_seconds"])
    dash = raw.get("dashboard", {})
    settings = Settings(
        detection=DetectionConfig(**detection), ai=AIConfig(**ai),
        correlation_minutes=raw.get("correlation", {}).get("window_minutes", 30),
        host=dash.get("host", "127.0.0.1"), port=dash.get("port", 8765),
    )
    if profile == "demo":
        root = PROJECT_ROOT / "demo_data"
        settings = replace(settings, dataset="demo", database=root / "demo.db",
                           log_file=root / "auth_logs.jsonl", reports=root / "reports",
                           port=settings.port + 1)
    elif profile != "live":
        raise ValueError(f"Unknown profile: {profile}")
    return settings
