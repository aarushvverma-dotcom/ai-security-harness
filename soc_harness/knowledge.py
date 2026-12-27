"""Local knowledge retrieval: heading-based chunks, cached embeddings.

Retrieved text is reference material. It is never evidence about an incident,
and only documents whose content hash is listed in manifest.json are used.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from .config import Settings
from .detection import BRUTE_FORCE, DISTRIBUTED, OFF_HOURS, SPRAYING, SUCCESS_AFTER_FAILURES

MAX_CHUNK = 1000
MIN_SIMILARITY = 0.60
DUPLICATE_SIMILARITY = 0.95

# Queries are fixed per rule, so attacker-controlled text never steers retrieval.
INCIDENT_QUERIES = {
    BRUTE_FORCE: "How to investigate repeated failed logins for one account from one source",
    SPRAYING: "How to investigate password spraying: one source failing against many accounts",
    DISTRIBUTED: "How to investigate failed logins for one account from many source addresses",
    SUCCESS_AFTER_FAILURES: "How to investigate a successful login after repeated failures and "
                            "possible account compromise",
    OFF_HOURS: "How to investigate a login outside normal business hours",
}


@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    source: str
    heading: str
    text: str

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()


def document_hash(path: Path) -> str:
    text = path.read_text(encoding="utf-8")     # universal newlines: stable across Git settings
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "section"


def chunk_document(name: str, text: str) -> list[Chunk]:
    title, heading, sections, body = Path(name).stem, "", [], []
    for line in text.splitlines():
        match = re.match(r"^(#{1,3})\s+(.*)", line)
        if not match:
            body.append(line)
            continue
        sections.append((heading, "\n".join(body).strip()))
        body = []
        if len(match[1]) == 1:
            title, heading = match[2].strip(), ""
        else:
            heading = match[2].strip()
    sections.append((heading, "\n".join(body).strip()))

    chunks, used = [], {}
    for heading, content in sections:
        if not content or heading.lower() == "sources":
            continue
        parts, current = [], ""
        for paragraph in re.split(r"\n\s*\n", content):
            if current and len(current) + len(paragraph) > MAX_CHUNK:
                parts.append(current)
                current = ""
            current = f"{current}\n\n{paragraph}".strip()
        parts.append(current)
        for part in parts:
            base = f"{Path(name).stem}#{_slug(heading or 'introduction')}"
            used[base] = used.get(base, 0) + 1
            chunk_id = base if used[base] == 1 else f"{base}-{used[base]}"
            label = f"{title}: {heading}" if heading else title
            chunks.append(Chunk(chunk_id, name, label, f"{label}\n{part[:MAX_CHUNK * 2]}"))
    return chunks


class KnowledgeBase:
    def __init__(self, settings: Settings, embed):
        self.folder = settings.knowledge
        self.cache = settings.knowledge_cache
        self.model = settings.ai.embedding_model
        self.embed = embed          # callable: list[str] -> list[vector]
        self.excluded: list[str] = []

    # -- approval --------------------------------------------------------
    @property
    def manifest(self) -> Path:
        return self.folder / "manifest.json"

    def approve(self) -> dict:
        """Explicit human step: trust the current content of every document."""
        hashes = {p.name: document_hash(p) for p in sorted(self.folder.glob("*.md"))}
        self.manifest.write_text(json.dumps(hashes, indent=2) + "\n", encoding="utf-8", newline="\n")
        return hashes

    def chunks(self) -> list[Chunk]:
        approved = json.loads(self.manifest.read_text("utf-8")) if self.manifest.exists() else {}
        self.excluded, found = [], []
        for path in sorted(self.folder.glob("*.md")):
            if approved.get(path.name) != document_hash(path):
                self.excluded.append(path.name)
                continue
            found += chunk_document(path.name, path.read_text(encoding="utf-8"))
        return found

    # -- embeddings ------------------------------------------------------
    def _vectors(self, texts: list[str], prefix: str) -> np.ndarray:
        """Normalised vectors; only text not seen before is embedded."""
        keys = [hashlib.sha256(f"{self.model}\0{prefix}\0{text}".encode()).hexdigest()
                for text in texts]
        with closing(sqlite3.connect(self.cache, timeout=30)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS vectors (key TEXT PRIMARY KEY, data BLOB NOT NULL)")
            known = {}
            for key in keys:
                row = db.execute("SELECT data FROM vectors WHERE key = ?", (key,)).fetchone()
                if row:
                    known[key] = np.frombuffer(row[0], dtype=np.float32)
        missing = [(key, text) for key, text in zip(keys, texts) if key not in known]
        if missing:
            for (key, _), vector in zip(missing, self.embed([prefix + text for _, text in missing])):
                array = np.asarray(vector, dtype=np.float32)
                norm = float(np.linalg.norm(array))
                if not np.isfinite(norm) or norm == 0:
                    raise ValueError("Invalid embedding vector")
                known[key] = array / norm
            with closing(sqlite3.connect(self.cache, timeout=30)) as db, db:
                db.executemany("INSERT OR REPLACE INTO vectors VALUES (?, ?)",
                               [(key, known[key].tobytes()) for key, _ in missing])
        self.last_embedded = len(missing)
        return np.stack([known[key] for key in keys])

    def search(self, query: str, limit: int = 3, budget_chars: int = 2400,
               minimum: float = MIN_SIMILARITY) -> list[dict]:
        chunks = self.chunks()
        if not chunks:
            return []
        matrix = self._vectors([chunk.text for chunk in chunks], "search_document: ")
        scores = matrix @ self._vectors([query[:2000]], "search_query: ")[0]
        chosen, spent = [], 0
        for index in np.argsort(-scores, kind="stable"):
            if scores[index] < minimum or len(chosen) == limit:
                break
            chunk = chunks[index]
            if any(float(matrix[index] @ matrix[other]) > DUPLICATE_SIMILARITY for other in chosen):
                continue
            if spent + len(chunk.text) > budget_chars:
                continue
            chosen.append(index)
            spent += len(chunk.text)
        return [{"chunk_id": chunks[i].chunk_id, "source": chunks[i].source,
                 "heading": chunks[i].heading, "text": chunks[i].text,
                 "sha256": chunks[i].digest, "similarity": round(float(scores[i]), 3)}
                for i in chosen]

    def for_incident(self, alert_type: str) -> list[dict]:
        return self.search(INCIDENT_QUERIES[alert_type])
