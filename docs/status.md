# Development status

Updated 28 December 2026. Version 0.4.0, branch `main`.

**Current milestone:** core platform complete for portfolio demonstration.

**Completed:** audit and backup; detection and verification; constrained AI interpretation; durable queue and recovery; incident management; severity and correlation; approved retrieval; dashboard; tests, evaluation and benchmarks; documentation.

**Known defects:** none open. Design limits are listed in the [README](../README.md#limitations), [detection rules](detection-rules.md) and [threat model](threat-model.md).

**Test results:** see [testing](testing.md). **Architecture decisions:** see [architecture](architecture.md#decisions).

## Historical records

Incidents 1 to 6, 10, 11, 12 and 16 fail current verification because their evidence mixes unrelated events. They are preserved, shown as unverifiable, and cannot be investigated again. Incidents 23 to 26, which had failed because of the report-structure error, now have `v4` reports.

## Open decisions

- Choose a license. None has been added.
- Set a real Git identity; commits use a placeholder.
- Decide whether to make the GitHub repository public. It was uploaded as private.

## Optional features, ranked

| Rank | Feature | Assessment |
|---:|---|---|
| 1 | Windows Event Log ingestion | Most useful: replaces synthetic data with a real source. Needs a mapping for events 4624 and 4625, and privacy care. |
| 2 | Labelled detection evaluation | Would support claims about accuracy, which cannot be made today. |
| 3 | Comparison of local models | Low effort, because `evaluate` and `benchmark` exist. |
| 4 | Sigma rule import | Good interoperability, but its correlation rules need careful mapping. |
| 5 | Dashboard login and roles | Only needed if it stops being a single-user local tool. |
| 6 | Asset and identity context | Needs data that does not exist here. |
| 7 | Automated response | Not recommended. It contradicts the analyst-decides design. |
