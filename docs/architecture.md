# Architecture

| Module | Responsibility |
|---|---|
| `config` | The only source of thresholds, time zones and limits (`harness.toml`) |
| `events` | Validates untrusted records and gives each a stable identity |
| `detection` | Incremental rules and episode tracking |
| `verification` | Independent re-derivation of an alert from its evidence |
| `assessment` | Rule-based severity, confidence, impact and correlation |
| `storage` | Schema, migrations, durable queue, revisions, audit |
| `monitor` | Log tailing with a transactional checkpoint |
| `knowledge` | Approved documents, chunking, cached embeddings |
| `ollama` | Bounded, loopback-only model client |
| `interpretation` | Prompt, output schema and validation |
| `reporting` | Structured data to Markdown; nothing parses Markdown |
| `worker` | Claims tasks, retries, recovers, shuts down |
| `dashboard`, `cli` | Interfaces |

## Event to report

```mermaid
sequenceDiagram
  participant Log
  participant Monitor
  participant DB as SQLite
  participant Worker
  participant Model as Ollama
  Log->>Monitor: complete lines after the saved offset
  Monitor->>Monitor: validate, detect, select evidence
  Monitor->>DB: one transaction: events, verified incidents, new offset
  Worker->>DB: claim the most severe due task (lease)
  DB-->>Worker: evidence, verified again
  Worker->>Model: aliased facts, approved references, JSON schema
  Model-->>Worker: JSON
  Worker->>Worker: validate or reject
  Worker->>DB: new report revision, only if the lease is still held
```

## Decisions

**Identity never uses the clock.** An incident fingerprint is the rule, its scope and the event that crossed the threshold. The earlier five-minute buckets split one attack in two at a boundary and could merge two attacks inside a bucket.

**Episodes.** Once a threshold rule fires, more activity in the same scope extends that incident until a full window passes quietly. Evidence stays frozen at the trigger; the episode's size, accounts and sources are shown separately.

**The offset commits with the incidents.** A crash before commit replays the batch; a crash after it does not. Fingerprints make replay harmless. On start, detection state is rebuilt from the tail of the log, so patterns that span a restart are still found.

**The first run treats an existing log as history**, so it raises no alerts for old events. Use `--from-start` to process it instead.

**SQLite is the queue.** WAL mode and immediate transactions give exclusive claims without a message broker.

**Structured data, one renderer.** The old report failure came from splicing Markdown at an exact placeholder. The dashboard renders JSON through auto-escaped templates and never converts Markdown to HTML.

**Flask with server-rendered pages.** The dashboard is a set of pages and forms over SQLite. This avoids a build step, suits a strict content security policy, and needs two packages. It polls one small status document every four seconds and re-fetches content only when that changes.

**NumPy instead of ChromaDB.** A few dozen chunks do not need a vector database.
