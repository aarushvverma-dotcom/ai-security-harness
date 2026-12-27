# Threat model

**Assets:** incident evidence, analyst decisions, and the credibility of reports. **Assumption:** the Windows account and machine are trusted. **Attacker:** controls log content such as usernames, may influence a reference document, or runs a website that the analyst visits.

| Threat | Mitigation | Remaining risk |
|---|---|---|
| Instructions in a username | Aliases; model has no tools | A person can still be misled by the name itself |
| Script in log or model text | Auto-escaping, strict CSP with no inline code, Markdown never rendered as HTML | Exported Markdown is escaped but opened in other software |
| Terminal or bidirectional control characters | Displayed as escaped code points | None known |
| Malformed or huge log lines | Size limits; bad lines counted and skipped | Rejected lines are only visible in the console log |
| Alert flooding | Episodes, severity-first queue, bounded memory | Many distinct sources still create many incidents |
| Log truncation or rotation | Detected by size and a hash of the file's start | Unread lines in the old file are lost |
| Poisoned reference document | Approval by content hash, output validation | A reviewer can approve a bad document |
| Malicious website calling the dashboard | Loopback only, host allowlist, CSRF token, origin check, SameSite cookie | None known |
| SQL injection, path traversal | Bound parameters, allowlisted sort keys; no path comes from a request | None known |
| Evidence sent off the machine | Loopback-only model address, proxies ignored | Ollama itself is trusted |
| Another local user or process | None | **Accepted:** the dashboard has no login |

Data is stored unencrypted. Use disk encryption for anything sensitive. Do not expose the dashboard on a network; the configuration refuses non-loopback addresses, and remote access would first need authentication and TLS.

This project refers to NIST and MITRE guidance. It does not claim compliance with any framework.
