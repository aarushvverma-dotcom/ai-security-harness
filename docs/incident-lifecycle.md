# Incident lifecycle

Two independent states: what the **analyst** decided, and what the **AI investigation** is doing.

```mermaid
stateDiagram-v2
  [*] --> open
  open --> investigating
  open --> resolved
  open --> false_positive
  investigating --> open
  investigating --> resolved
  investigating --> false_positive
  resolved --> open
  false_positive --> open
```

```mermaid
stateDiagram-v2
  [*] --> pending
  pending --> running: claimed with a lease
  running --> completed: validated report stored
  running --> pending: retry later or interrupted
  running --> failed: attempts used up or evidence invalid
  failed --> pending: analyst retries
  completed --> pending: analyst requests a new revision
```

## Retries

| Cause | Behaviour |
|---|---|
| Evidence cannot be verified | Fails at once. Retry is refused. |
| Malformed, truncated or rejected output | Up to 3 attempts, after 10 then 60 seconds |
| Timeout while Ollama is healthy | Same limit |
| Ollama unavailable | Waits. No attempts are used. |

## Interruption

A claim holds a lease of the request timeout plus 90 seconds (270 seconds by default). On Ctrl+C the worker has 45 seconds to finish, after which the task returns to the queue. After a crash the task returns when its lease expires. A worker that lost its lease cannot store a result.

## Preservation

- Database triggers reject changes to evidence, report revisions and audit entries. They prevent accidents, not a determined user with file access.
- A new investigation adds a revision. Older reports keep their original text and version label.
- Report versions: `legacy` and `v2` predate evidence isolation, `v3` was never stored successfully, and `v4` is the structured format.
- Migration makes a backup first, runs once, and does not alter existing values. Opening the CLI viewer is read-only.
