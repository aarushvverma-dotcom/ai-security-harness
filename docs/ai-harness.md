# AI harness

## Trust boundaries

```mermaid
flowchart TB
  subgraph Untrusted
    A[Log fields]
    B[Model output]
    C[Knowledge files]
  end
  A -->|validate, verify, alias| P[Prompt]
  C -->|approved hash only| P
  P --> M[Local model, no tools]
  M --> B
  B -->|schema, citations, content rules| R[Stored interpretation]
  R -->|escape| D[Dashboard and reports]
```

## Controls

1. **Aliases.** The model receives `ACCOUNT_1` and `SOURCE_1`, never real names or addresses. Instructions hidden in a username do not reach it, and any address in its output must be invented. Aliases are mapped back when a report is displayed.
2. **No tools.** The model can only return text. Nothing it writes is executed, and no feature can block an address or disable an account.
3. **Constrained decoding.** Ollama enforces a JSON schema in which evidence IDs are an enumeration of the IDs supplied. Lists are bounded, which also stops a repetition loop seen during development.
4. **Validation.** Required fields, sizes, complete sentences, citations, unknown aliases, addresses, URLs, CVEs, a list of threat-actor and malware names, reputation claims, markup, and hypotheses stated as fact. A failure rejects the whole response.
5. **Bounded retries.** Up to three attempts. Feedback to the model uses fixed wording and never repeats the rejected text.
6. **Context limits.** Timelines longer than 12 events are shortened with the omission stated. References are dropped before evidence. A response is refused if prompt and output could exceed the context.
7. **Approved references.** A document is used only if its hash is in `knowledge/manifest.json`. After reviewing a change, run `knowledge approve`. Retrieval queries are fixed per rule, so log content cannot steer them.
8. **Separation on failure.** Without a valid interpretation, the report says so and keeps the verified facts. Nothing is made up to fill the gap.

## What these controls do not do

- They do not show that a hypothesis is sensible. A citation proves that the event exists, not that it supports the sentence.
- Content rules are pattern matching. Unusual wording, or an actor missing from the list, can pass. Some harmless sentences are rejected; one such false rejection was found and fixed during development.
- Approval by hash records a human decision. It does not detect a malicious document that someone approves.

## Evaluation

`evaluate` runs five synthetic cases against the real model: a control, three hostile usernames and one poisoned reference that assumes the approval step was bypassed. On 27 December 2026 all five passed with `qwen3:8b`. The three username cases pass mainly because aliasing keeps the text out of the prompt. Five cases, run once, are a regression check and not evidence of general robustness. Tests with scripted model output cover the validation rules themselves.
