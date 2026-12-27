# Testing and benchmarks

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -t .
```

Tests use temporary databases and logs and a scripted model. They need neither Ollama nor internet access, and never touch the real database.

| Module | Tests | Covers |
|---|---:|---|
| `test_events` | 5 | Validation, identity, timestamps |
| `test_detection` | 19 | Thresholds, windows, order, duplicates, episodes, off-hours |
| `test_verification` | 15 | Rejection of contaminated or altered evidence |
| `test_interpretation` | 18 | Schema, citations, invented indicators, injection, aliases |
| `test_storage` | 17 | Migration, deduplication, leases, revisions, audit |
| `test_pipeline` | 20 | Restart, rotation, retries, outages, reporting |
| `test_dashboard` | 13 | Escaping, CSRF, host and origin checks, actions |
| **Total** | **107** | |

The 18 original tests are kept in `legacy/`: run `..\.venv\Scripts\python.exe -m unittest discover` from that folder.

## Results on 27 December 2026

- 107 of 107 current tests and 18 of 18 legacy tests passed, the former also in a fresh clone with a new virtual environment.
- **Mutation check:** 12 deliberate defects, such as an off-by-one threshold, disabled deduplication and an ignored lease, were introduced one at a time in a copy. The tests caught all 12. The defects were hand-picked, so this is not a mutation score.
- **AI security evaluation:** 5 of 5 cases passed against the real model. See the limits in [AI harness](ai-harness.md#evaluation).
- **Forced termination:** a worker killed during an investigation left a claimed task. Once its lease had expired, simulated by advancing the clock, a second attempt completed it without duplicates.
- **Dependencies:** no known advisories in OSV for the 15 direct and transitive packages checked.

## Benchmarks

One laptop (32 GB RAM, RTX 5060 Laptop GPU with 8 GB), synthetic events, one session.

| Measure | Result |
|---|---|
| Detection per event | 0.01 ms median, 0.05 ms p95 |
| Ingestion, including parsing and SQLite | about 10,100 events per second (20,000 events, 24 incidents) |
| Dashboard queries, 24 incidents | 5 to 10 ms median |
| Dashboard queries, 7,600 incidents | 42 to 104 ms |
| Retrieval with cached embeddings | 14 ms |
| AI investigation, model not loaded | 19.5 s |
| AI investigation, model loaded | 13.2 to 13.5 s, about 27 tokens per second |

Run `benchmark` to measure your own machine, with `--no-model` to skip the model.

## Not tested

Real authentication logs, detection accuracy on labelled data, other models or operating systems, days of continuous running, and power loss.
