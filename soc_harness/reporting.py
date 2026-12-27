"""Presentation only: structured report in, Markdown out. Nothing parses Markdown."""
from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from . import REPORT_VERSION
from .assessment import ATTACK_MAPPING
from .interpretation import CITED, SECTIONS, build_aliases


def escape(value) -> str:
    """Neutralise Markdown, HTML and control characters in untrusted text."""
    text = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in str(value))
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_{}\[\]()#+!|~])", r"\\\1", text)


def resolve_aliases(text: str, facts: dict) -> str:
    """Map ACCOUNT_1 / SOURCE_1 back to real values, in a single pass."""
    aliases = build_aliases(facts)
    return re.sub(r"\b(?:ACCOUNT|SOURCE)_\d+\b", lambda m: aliases.get(m[0], m[0]), text)


def present_interpretation(interpretation: dict, facts: dict) -> list[dict]:
    """Sections ready for display. Values remain untrusted and need output escaping."""
    result = []
    for name, title in SECTIONS.items():
        entries = [{"text": resolve_aliases(item["hypothesis"] if name in CITED else item, facts),
                    "evidence_ids": item["evidence_ids"] if name in CITED else []}
                   for item in interpretation[name]]
        result.append({"name": name, "title": title, "entries": entries})
    return result


def render_markdown(incident: dict, facts: dict | None, assessment: dict | None = None,
                    interpretation: dict | None = None, sources: list | None = None,
                    unavailable: str = "", model: str = "") -> str:
    lines = [f"# Security incident {incident['id']}", "",
             f"- Report version: {REPORT_VERSION}",
             f"- Detection: {escape(incident['alert_type'])}",
             f"- Created: {incident['created_at']}", ""]
    add = lines.append
    if facts is None:
        lines += ["## Verified observations", "",
                  "**Not available.** The stored evidence does not support this alert, so no facts "
                  f"are presented: {escape(incident.get('evidence_error') or 'unknown reason')}.", ""]
    else:
        lines += ["## Verified observations", "",
                  "Established by deterministic checks on the supplied log records.", "",
                  f"- Rule satisfied: {escape(facts['rule'])}",
                  f"- Accounts: {', '.join(map(escape, facts['accounts']))}",
                  f"- Source IPs: {', '.join(map(escape, facts['source_ips']))}",
                  f"- Failed logins: {facts['failed_login_count']}",
                  f"- Successful logins: {facts['successful_login_count']}",
                  f"- Period: {facts['first_event_utc']} to {facts['last_event_utc']}", "",
                  f"**Limitation:** {facts['limitation']}", ""]
        if episode := incident.get("episode"):
            lines += [f"**Episode so far:** {episode['events']} failed logins, "
                      f"{len(episode['accounts'])} account(s), {len(episode['source_ips'])} source IP(s). "
                      "The timeline below holds the events that triggered detection.", ""]
        if facts["offsets_assumed"]:
            lines += [f"**Timestamp caution:** {facts['offsets_assumed']} of {facts['event_count']} "
                      "records had no UTC offset and were read as "
                      f"{facts['naive_timestamp_timezone']}. Relative timing is unaffected; "
                      "absolute times may be wrong.", ""]
        lines += ["### Evidence timeline", "", "| ID | Time (UTC) | Account | Source IP | Event |",
                  "|---|---|---|---|---|"]
        for e in facts["timeline"]:
            add(f"| {e['evidence_id']} | {e['timestamp_utc']} | {escape(e['username'])} | "
                f"{escape(e['source_ip'])} | {escape(e['event'])} |")
        add("")
        if facts["alert_type"] in ATTACK_MAPPING:
            technique, name = ATTACK_MAPPING[facts["alert_type"]]
            lines += [f"Pattern consistent with MITRE ATT&CK {technique} ({name}). This is not a "
                      "confirmed observation of that technique.", ""]
    if assessment:
        lines += ["## Rule-based assessment", "",
                  f"- Severity: {assessment['severity']}. " + " ".join(map(escape, assessment["severity_reasons"])),
                  f"- Detection confidence: {assessment['detection_confidence']}. {assessment['confidence_reason']}",
                  f"- Potential impact: {assessment['potential_impact']}. {assessment['impact_reason']}",
                  f"- Evidence completeness: {assessment['evidence_completeness']}. "
                  + " ".join(map(escape, assessment["evidence_gaps"])), ""]
    lines += ["## AI interpretation (hypotheses, not facts)", ""]
    if interpretation and facts:
        lines += [f"Generated locally by {escape(model or 'the configured model')}. Structure and "
                  "citations were checked; the reasoning was not. Review before acting.", ""]
        for section in present_interpretation(interpretation, facts):
            lines += [f"### {section['title']}", ""]
            for entry in section["entries"]:
                cited = f" (cites {', '.join(entry['evidence_ids'])})" if entry["evidence_ids"] else ""
                add(f"- {escape(entry['text'])}{cited}")
            add("")
        if sources:
            lines += ["### Reference material supplied to the model", "",
                      "General guidance, not evidence about this incident.", ""]
            lines += [f"- {escape(s['heading'])} ({escape(s['chunk_id'])})" for s in sources]
            add("")
    else:
        lines += [f"**Unavailable.** {escape(unavailable or 'No interpretation has been generated.')} "
                  "The verified observations above do not depend on it.", ""]
    return "\n".join(lines).rstrip() + "\n"


def report_for(incident: dict) -> str:
    """Current report for an incident as returned by Store.get()."""
    current = next((r for r in incident["revisions"] if r["interpretation"]), None)
    return render_markdown(
        incident, incident["facts"], incident["assessment"],
        current and current["interpretation"], current and current["sources"],
        unavailable=(f"Investigation {incident['investigation_status']}"
                     + (f": {incident['investigation_error']}" if incident["investigation_error"] else "")
                     + "."),
        model=current["model"] if current else "")


def write_report(folder: Path, name: str, markdown: str) -> Path:
    """Atomic write: readers see the whole report or none of it."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+\.md", name) or name.startswith("."):
        raise ValueError("Unsafe report file name")
    folder.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=folder, suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as file:
            file.write(markdown)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, folder / name)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return folder / name
