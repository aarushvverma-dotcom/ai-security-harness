"""Minimal Ollama client. Loopback only, no proxies, no redirects, bounded reads."""
from __future__ import annotations

import json
import time

import requests

from .config import AIConfig

MAX_RESPONSE_BYTES = 2_000_000


class ModelUnavailable(RuntimeError):
    """Ollama cannot be reached, timed out, or cannot serve the model. Transient."""


class ModelOutputError(ValueError):
    """The model answered, but the answer is unusable. Retried a bounded number of times."""


class OllamaClient:
    def __init__(self, config: AIConfig, session: requests.Session | None = None):
        self.config = config
        self.session = session or requests.Session()
        self.session.trust_env = False      # never send evidence through a proxy

    def _call(self, method: str, path: str, body=None, timeout: float = 5) -> dict:
        url = self.config.base_url.rstrip("/") + path
        deadline = time.monotonic() + timeout
        try:
            with self.session.request(method, url, json=body, timeout=(3, timeout),
                                      stream=True, allow_redirects=False) as response:
                data = bytearray()
                for chunk in response.iter_content(65536):
                    data += chunk
                    if len(data) > MAX_RESPONSE_BYTES:
                        raise ModelOutputError("The model response exceeds the size limit")
                    if time.monotonic() > deadline:
                        raise ModelUnavailable("Ollama did not finish in time")
                status = response.status_code
        except requests.RequestException as error:
            raise ModelUnavailable(f"Ollama is unavailable ({type(error).__name__})") from error
        if status != 200:
            raise ModelUnavailable(f"Ollama returned HTTP {status}: {bytes(data[:200])!r}")
        try:
            result = json.loads(data)
        except ValueError as error:
            raise ModelOutputError("Ollama returned malformed JSON") from error
        if not isinstance(result, dict):
            raise ModelOutputError("Ollama returned an unexpected structure")
        if result.get("error"):
            raise ModelUnavailable(str(result["error"])[:300])
        return result

    def health(self) -> dict:
        try:
            tags = self._call("GET", "/api/tags", timeout=3)
            names = {model.get("name", "") for model in tags.get("models", [])}
        except (ModelUnavailable, ModelOutputError) as error:
            return {"available": False, "detail": str(error)[:200]}

        def has(name):
            return name in names or f"{name}:latest" in names
        missing = [name for name in (self.config.model, self.config.embedding_model) if not has(name)]
        if not has(self.config.model):
            return {"available": False, "detail": f"Model not installed: {self.config.model}"}
        return {"available": True,
                "detail": f"Missing: {', '.join(missing)}" if missing else self.config.model}

    def chat(self, messages: list[dict], schema: dict | None = None,
             output_tokens: int | None = None) -> tuple[str, dict]:
        budget = output_tokens or self.config.output_tokens
        body = {"model": self.config.model, "messages": messages, "think": False, "stream": False,
                "keep_alive": "10m",
                "options": {"num_predict": budget, "num_ctx": self.config.context_tokens,
                            "temperature": 0.2}}
        if schema:
            body["format"] = schema
        started = time.perf_counter()
        result = self._call("POST", "/api/chat", body, self.config.request_timeout_seconds)
        message = result.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        metrics = {
            "seconds": round(time.perf_counter() - started, 2),
            "load_seconds": round((result.get("load_duration") or 0) / 1e9, 2),
            "prompt_tokens": result.get("prompt_eval_count"),
            "output_tokens": result.get("eval_count"),
        }
        if result.get("eval_duration"):
            metrics["tokens_per_second"] = round(
                (result.get("eval_count") or 0) / (result["eval_duration"] / 1e9), 1)
        if result.get("done") is not True:
            raise ModelOutputError("The model did not finish its response")
        if result.get("done_reason") != "stop":
            raise ModelOutputError(f"The response was truncated ({result.get('done_reason')})")
        if (metrics["prompt_tokens"] or 0) + budget > self.config.context_tokens:
            raise ModelOutputError("The prompt does not fit the model context")
        if not isinstance(content, str) or not content.strip():
            raise ModelOutputError("The model returned an empty response")
        return content, metrics

    def embed(self, texts: list[str]) -> list[list[float]]:
        result = self._call("POST", "/api/embed",
                            {"model": self.config.embedding_model, "input": texts,
                             "keep_alive": "10m"}, 60)
        vectors = result.get("embeddings")
        if not isinstance(vectors, list) or len(vectors) != len(texts):
            raise ModelOutputError("Unexpected embedding response")
        return vectors
