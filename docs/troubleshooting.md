# Troubleshooting

| Symptom | Cause and action |
|---|---|
| Ollama shows as unavailable | Start the Ollama app or run `ollama serve`. Queued incidents resume by themselves. |
| "Model not installed" | `ollama pull qwen3:8b` |
| Monitor or AI worker shows as stopped | Only the dashboard is running. Use `run`. |
| New events do not raise an incident | They may extend an existing episode, or have been in the log at first start. `analyze` shows what the rules find in the whole file. |
| An incident stays "running" after a crash | It returns to the queue when its lease expires, within 270 seconds, while a worker is running. |
| First investigation is slow | The model is loading. See the timings in [testing](testing.md). |
| "Database needs migration" | `python -m soc_harness migrate` (makes a backup first) |
| "This form has expired" | The server restarted. Reload the page. |
| References missing from reports | `knowledge status` lists documents that changed since approval. |
| Port already in use | Another instance is running, or change `port` in `harness.toml`. Demo uses the next port up. |
| Reset the demonstration | Stop it, then delete `demo_data`. |
