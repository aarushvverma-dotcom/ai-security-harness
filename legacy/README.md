# Superseded modules

The original scripts, unmodified, kept to show how the project evolved. Nothing in
`soc_harness` imports them. **Do not run the database or monitor scripts against the
current database**; they predate its schema and safeguards.

| Script | Replaced by | Why |
|---|---|---|
| `live_monitor.py` | `soc_harness.monitor`, `worker` | In-memory queue, clock-bucket fingerprints, Markdown used as an interface |
| `report_engine.py`, `log_analyzer.py` | `verification`, `detection` | Thresholds defined twice, with conflicting business time zones |
| `incident_database.py`, `view_incidents.py` | `storage` | Viewer could modify investigation state |
| `ai_investigator.py`, `soc_assistant.py` | `interpretation` | Sent unrelated events to the model |
| `incident_correlator.py` | `assessment.relate` | Grouped by account name with no time limit |
| `semantic_search.py`, `vector_database.py`, `rag_assistant.py`, `security_assistant.py`, `knowledge_test.py` | `knowledge`, `ask` command | Re-embedded every document per query, or needed ChromaDB |

Their original 18 tests still pass: `cd legacy`, then `python -m unittest`.
