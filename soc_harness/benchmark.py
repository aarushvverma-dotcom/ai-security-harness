"""Local performance measurements on synthetic data in a temporary folder."""
from __future__ import annotations

import json
import logging
import platform
import random
import statistics
import tempfile
import time
import tracemalloc
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .config import Settings
from .detection import DetectionEngine
from .evaluation import _facts
from .events import FAILED, SUCCESS, parse_record
from .interpretation import interpret
from .knowledge import KnowledgeBase
from .monitor import LogMonitor
from .ollama import ModelOutputError, OllamaClient
from .storage import Store


def _records(count: int) -> list[dict]:
    rng, now = random.Random(1), datetime(2026, 1, 5, 5, tzinfo=timezone.utc)
    return [{"timestamp": (now + timedelta(seconds=i)).isoformat(), "username": f"u{rng.randrange(400)}",
             "source_ip": f"10.0.{rng.randrange(4)}.{rng.randrange(1, 250)}",
             "event": FAILED if rng.random() < .3 else SUCCESS} for i in range(count)]


def _ms(values) -> str:
    ordered = sorted(values)
    return (f"median {statistics.median(ordered) * 1000:.2f} ms, "
            f"p95 {ordered[int(len(ordered) * .95) - 1] * 1000:.2f} ms")


def run(settings: Settings, out, model: bool = True):
    out(f"{platform.system()} {platform.release()}, {platform.processor()}, Python {platform.python_version()}")
    logging.getLogger("harness").setLevel(logging.ERROR)
    count = 20_000
    records = _records(count)
    events = [parse_record(r) for r in records]
    engine, times = DetectionEngine(settings.detection), []
    for event in events:
        start = time.perf_counter()
        engine.process(event)
        times.append(time.perf_counter() - start)
    out(f"Detection per event ({count} events): {_ms(times)}")
    tracemalloc.start()
    engine = DetectionEngine(settings.detection)
    for event in events:
        engine.process(event)
    out(f"Engine state for {len(engine)} tracked events: {tracemalloc.get_traced_memory()[0] / 1e6:.1f} MB "
        "(events themselves excluded)")
    tracemalloc.stop()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        temporary = replace(settings, database=Path(folder) / "b.db", log_file=Path(folder) / "b.jsonl")
        temporary.log_file.write_text("".join(json.dumps(r) + "\n" for r in records), "utf-8", newline="\n")
        store = Store(temporary.database, settings.detection)
        monitor = LogMonitor(temporary, store, from_start=True)
        start = time.perf_counter()
        while monitor.offset < temporary.log_file.stat().st_size:
            monitor.poll()
        seconds = time.perf_counter() - start
        total = store.summary()["total"]
        out(f"End-to-end ingestion with persistence: {count / seconds:,.0f} events/s ({total} incidents)")
        for label, call in (("Incident search", lambda: store.search(text="u1", sort="severity")),
                            ("Incident detail", lambda: store.get(max(total, 1))),
                            ("Dashboard summary", store.summary)):
            samples = []
            for _ in range(60):
                start = time.perf_counter()
                call()
                samples.append(time.perf_counter() - start)
            out(f"{label}: {_ms(samples)}")
    if not model:
        return
    client = OllamaClient(settings.ai)
    if not client.health()["available"]:
        out("Ollama is unavailable; model measurements skipped.")
        return
    base = KnowledgeBase(settings, client.embed)
    start = time.perf_counter()
    sources = base.for_incident("SUCCESS_AFTER_REPEATED_FAILURES")
    out(f"Knowledge retrieval, {base.last_embedded} text(s) embedded: {(time.perf_counter() - start) * 1000:.0f} ms")
    samples = []
    for _ in range(20):
        start = time.perf_counter()
        base.for_incident("SUCCESS_AFTER_REPEATED_FAILURES")
        samples.append(time.perf_counter() - start)
    out(f"Knowledge retrieval, cached: {_ms(samples)}")
    # Ollama only accepts keep_alive=0 as an unload request; this measures a true cold start.
    client._call("POST", "/api/chat", {"model": settings.ai.model, "messages": [], "keep_alive": 0}, 30)
    time.sleep(2)
    facts = _facts(settings, "alice", True)
    for label in ("cold", "warm 1", "warm 2", "warm 3"):
        start = time.perf_counter()
        try:
            _, _, m = interpret(client, settings.ai, facts, sources)
            out(f"Investigation, {label}: {time.perf_counter() - start:.1f} s (load {m['load_seconds']} s, "
                f"{m['prompt_tokens']} prompt and {m['output_tokens']} output tokens, "
                f"{m.get('tokens_per_second')} tokens/s)")
        except ModelOutputError as error:
            out(f"Investigation, {label}: {time.perf_counter() - start:.1f} s, rejected: {error}")
