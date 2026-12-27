"""Background AI investigation worker over the durable SQLite queue."""
from __future__ import annotations

import logging
import threading
import time
import uuid

from . import REPORT_VERSION
from .config import Settings
from .interpretation import GuardrailError, interpret
from .knowledge import KnowledgeBase
from .ollama import ModelOutputError, ModelUnavailable, OllamaClient
from .reporting import render_markdown, write_report
from .storage import Store
from .verification import EvidenceError

log = logging.getLogger("harness.worker")
IDLE_SECONDS = 1.0
HEALTH_SECONDS = 10.0


class InvestigationWorker:
    def __init__(self, settings: Settings, store: Store, client: OllamaClient | None = None,
                 knowledge: KnowledgeBase | None = None):
        self.settings, self.store = settings, store
        self.client = client or OllamaClient(settings.ai)
        self.knowledge = knowledge or KnowledgeBase(settings, self.client.embed)
        self.owner = f"worker-{uuid.uuid4().hex[:12]}"
        self.stop_event = threading.Event()
        self.current: dict | None = None
        self._feedback: dict[int, str] = {}
        self._thread: threading.Thread | None = None
        self._state = ("starting", "")

    # -- one task --------------------------------------------------------
    def run_once(self) -> bool:
        """Claim and process at most one attempt. True if a task was claimed."""
        self.store.recover_stale(self.settings.ai.max_auto_attempts)
        task = self.store.claim(self.owner, self.settings.ai.request_timeout_seconds + 90)
        if task is None:
            return False
        self.current = task
        try:
            self._investigate(task)
        finally:
            self.current = None
        return True

    def _sources(self, alert_type: str) -> tuple[list[dict], str]:
        try:
            return self.knowledge.for_incident(alert_type), ""
        except Exception as error:      # retrieval is optional context
            log.warning("Knowledge retrieval failed: %s", error)
            return [], f"retrieval failed: {type(error).__name__}"

    def _investigate(self, task: dict):
        number, ai = task["id"], self.settings.ai
        log.info("Incident %s: investigation attempt %s", number, task["investigation_attempts"])
        try:
            incident = self.store.get(number)
            if incident["facts"] is None:
                raise EvidenceError(incident["evidence_error"])
            sources, note = self._sources(incident["alert_type"])
            result, used, metrics = interpret(self.client, ai, incident["facts"], sources,
                                              self._feedback.get(number, ""))
            if note:
                metrics["note"] = note
            kept = [{k: s[k] for k in ("chunk_id", "source", "heading", "sha256", "similarity")}
                    for s in used]
            markdown = render_markdown(incident, incident["facts"], incident["assessment"],
                                       result, kept, model=ai.model)
        except EvidenceError as error:
            self._failed(task, "evidence", error, permanent=True)
        except ModelUnavailable as error:
            # An outage is not the task's fault: only charge it if Ollama is actually up.
            outage = not self.client.health()["available"]
            self._failed(task, "unavailable", error, charge=not outage)
        except ModelOutputError as error:
            self._feedback[number] = str(error)
            self._failed(task, "guardrail" if isinstance(error, GuardrailError) else "output", error)
        except Exception as error:
            log.exception("Incident %s: internal error", number)
            self._failed(task, "internal", f"{type(error).__name__}: {error}")
        else:
            revision = self.store.complete(task, self.owner, interpretation=result, sources=kept,
                                           markdown=markdown, model=ai.model, metrics=metrics)
            self._feedback.pop(number, None)
            if revision is None:
                log.warning("Incident %s: result discarded, the lease was lost", number)
                return
            log.info("Incident %s: report revision %s stored (%ss)", number, revision,
                     metrics.get("seconds"))
            try:
                write_report(self.settings.reports,
                             f"incident_{number:06}_r{revision}_{REPORT_VERSION}.md", markdown)
            except OSError as error:    # the database copy is authoritative
                log.error("Incident %s: could not write the report file: %s", number, error)

    def _failed(self, task, kind, error, permanent=False, charge=True):
        ai = self.settings.ai
        final = permanent or (charge and task["auto_attempts"] >= ai.max_auto_attempts)
        delay = None if final else ai.backoff_for(task["auto_attempts"])
        if self.store.fail(task, self.owner, kind, str(error), delay, count_attempt=charge):
            log.warning("Incident %s: %s error: %s (%s)", task["id"], kind, error,
                        "failed" if final else f"retry in {delay}s")

    # -- lifecycle -------------------------------------------------------
    def _loop(self):
        available, checked = False, 0.0
        while not self.stop_event.is_set():
            try:
                if not available or time.monotonic() - checked > HEALTH_SECONDS:
                    health = self.client.health()
                    available, checked = health["available"], time.monotonic()
                    if not available:
                        # Nothing is claimed during an outage, so no attempts are wasted.
                        self._state = ("model unavailable", health["detail"])
                        self.stop_event.wait(5)
                        continue
                self._state = ("ready", self.settings.ai.model)
                if self.run_once():
                    checked = 0.0
                else:
                    self.stop_event.wait(IDLE_SECONDS)
            except Exception:
                log.exception("Worker loop error; continuing")
                self._state = ("error", "see the log")
                self.stop_event.wait(5)

    def _beat(self):
        while not self.stop_event.wait(5):
            self.beat()

    def beat(self):
        state, detail = self._state
        if self.current:
            state, detail = "investigating", f"incident {self.current['id']}"
        try:
            self.store.heartbeat("worker", state, detail)
        except Exception:
            log.exception("Heartbeat failed")

    def start(self):
        self.beat()
        self._thread = threading.Thread(target=self._loop, name="ai-worker", daemon=True)
        self._thread.start()
        threading.Thread(target=self._beat, name="ai-worker-heartbeat", daemon=True).start()

    def stop(self) -> dict:
        """Finish the active task within the grace period, or hand it back to the queue."""
        self.stop_event.set()
        if self._thread:
            self._thread.join(self.settings.ai.shutdown_grace_seconds)
        task, interrupted = self.current, None
        if task and self._thread and self._thread.is_alive():
            if self.store.fail(task, self.owner, "interrupted", "Stopped before completion", 0,
                               count_attempt=False):
                interrupted = task["id"]
        self.store.heartbeat("worker", "stopped")
        return {"interrupted": interrupted,
                "queued": self.store.summary()["investigations"]["pending"]}
