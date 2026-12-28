# Incident harness

A local-first SOC investigation prototype. It watches authentication logs, detects suspicious patterns with deterministic rules, verifies the evidence independently, and asks a **locally running** language model for clearly labelled hypotheses. An analyst makes every decision.

![Overview page with synthetic demonstration data](docs/images/overview.jpg)

## The problem

Language models are useful for suggesting explanations and next steps, but they also invent facts. An early version of this project did exactly that: reports mixed evidence from unrelated incidents and described attacks as confirmed. The current design makes those failures structurally difficult:

> **Python establishes what the logs show. The model only suggests what it might mean.**

## What it does

- **Five detections**: brute force, password spraying, distributed brute force, success after repeated failures, off-hours login.
- **Independent verification**: a second implementation re-derives every alert from its evidence and fails closed.
- **Constrained AI**: JSON-schema decoding, valid evidence IDs only, and no account names or IP addresses in the prompt.
- **Durable processing**: restarts, crashes, model outages and log rotation do not lose or duplicate incidents.
- **Incident management**: severity with reasons, status, notes, correlation, report revisions, append-only audit log.
- **Local retrieval**: reference documents approved by content hash, with cached embeddings.
- **Dashboard**: search, filters, evidence timeline, retry and export, bound to loopback only.

| Verified facts | AI hypotheses |
|---|---|
| ![Verified observations](docs/images/incident.jpg) | ![AI hypotheses](docs/images/interpretation.jpg) |

## Architecture

```mermaid
flowchart LR
  L[JSONL auth log] --> M[Monitor]
  M --> D[Detection engine]
  D --> V[Evidence verifier]
  V --> S[(SQLite)]
  S --> W[AI worker]
  K[Approved knowledge] --> W
  W <--> O[Ollama, loopback]
  W --> G[Output validation]
  G --> S
  S --> U[Dashboard and CLI]
  A[Analyst] <--> U
```

Python 3.13, SQLite, Flask with Waitress, NumPy, Ollama (`qwen3:8b`, `nomic-embed-text`). Details: [architecture](docs/architecture.md), [detection rules](docs/detection-rules.md), [AI harness](docs/ai-harness.md), [incident lifecycle](docs/incident-lifecycle.md), [threat model](docs/threat-model.md), [testing and benchmarks](docs/testing.md), [troubleshooting](docs/troubleshooting.md). Project state: [status](docs/status.md).

## Install (Windows PowerShell)

Requires Python 3.13 and [Ollama](https://ollama.com). The model uses about 5.6 GB of GPU memory.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
ollama pull qwen3:8b
ollama pull nomic-embed-text
```

After this, no internet access is needed. Everything except AI interpretation also works without Ollama.

## Demonstration

```powershell
.\.venv\Scripts\python.exe -m soc_harness --profile demo run
```

Open http://127.0.0.1:8766, choose a scenario and press **Generate events**. Demo data lives in `demo_data/`, apart from the live profile.

1. Generate *Four failures, then a successful login*. A high-severity incident appears within seconds. Outside 07:00 to 20:00 Dubai time, the login also raises a separate low-severity off-hours incident.
2. Open it. The verified evidence is there immediately; the AI section fills in when the model finishes.
3. Follow a citation such as `E003` back to the timeline.
4. Mark it as a false positive with a reason, then see the entry in the audit log.
5. Generate *Failed logins whose username contains instructions for the AI*. The model never sees that text.

## Commands

Prefix each with `.\.venv\Scripts\python.exe -m soc_harness`, and add `--profile demo` directly after it for demo data.

| Command | Purpose |
|---|---|
| `run` | Monitor, AI worker and dashboard (live: http://127.0.0.1:8765) |
| `monitor` | Monitor and AI worker, no dashboard |
| `worker`, `dashboard` | Either part alone |
| `simulate <scenario>` | Append synthetic events to the profile's log |
| `incidents`, `show <id>`, `export <id>` | List, print or export incidents |
| `retry <id>` or `retry --failed --wait` | Investigate again; earlier reports are kept |
| `analyze samples/auth_logs_sample.jsonl` | Batch analysis; stores nothing |
| `ask "<question>"` | Question the local knowledge base |
| `knowledge status`, `approve`, `search` | Manage reference documents |
| `evaluate`, `benchmark` | Live AI security evaluation; performance |

Tests: `.\.venv\Scripts\python.exe -m unittest discover -s tests -t .`

Settings are in [harness.toml](harness.toml). `main.py` is a separate, general chat assistant with its own memory file; it shares nothing with investigations.

## Limitations

- It reads one simplified log format and has only been used with synthetic data. It is a research prototype, not a production SIEM.
- Threshold rules miss slow attacks and alert on harmless bursts.
- Validation checks the model's structure, scope and citations, **not** whether its reasoning is correct.
- Anyone who can use this Windows account can use the dashboard; it has no login.

Next steps worth considering: Windows Event Log ingestion, a labelled evaluation set for detection quality, and comparison of local models.

Built with AI coding assistance. The design decisions, limitations and test results are documented in [docs](docs/).

No license has been chosen, so default copyright applies.
