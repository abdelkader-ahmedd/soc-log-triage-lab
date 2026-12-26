"""JSON and Markdown incident-report rendering.

Reports are deterministic for a given input: the "generated" timestamp is
derived from the latest event rather than the wall clock, so re-running the
tool on the same file produces byte-identical output (useful for diffs and
for the test suite).
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Iterable

from . import __version__
from .detectors import DetectorConfig
from .models import AuthEvent, Finding, isoformat_utc

DISCLAIMER = (
    "Findings are triage signals from threshold rules over the supplied "
    "logs. They are not proof of compromise. Confirm activity with account "
    "owners and change records before taking containment action."
)


def build_report(events: list[AuthEvent], findings: list[Finding],
                 sources: Iterable[str] = (), skipped_lines: int = 0,
                 config: DetectorConfig | None = None) -> dict[str, Any]:
    config = config or DetectorConfig()
    by_severity = Counter(item.severity for item in findings)
    by_rule = Counter(item.rule_id for item in findings)
    by_type = Counter(item.event_type for item in events)
    timestamps = [item.timestamp for item in events]
    return {
        "tool": "soc-log-triage",
        "version": __version__,
        "generated_at": isoformat_utc(max(timestamps)) if timestamps else None,
        "sources": sorted(sources),
        "summary": {
            "events_parsed": len(events),
            "lines_skipped": skipped_lines,
            "findings": len(findings),
            "findings_by_severity": {
                name: by_severity.get(name, 0)
                for name in ("critical", "high", "medium", "low", "info")
            },
            "findings_by_rule": dict(sorted(by_rule.items())),
            "events_by_type": dict(sorted(by_type.items())),
            "first_event": isoformat_utc(min(timestamps)) if timestamps else None,
            "last_event": isoformat_utc(max(timestamps)) if timestamps else None,
        },
        "config": {
            "brute_force_threshold": config.brute_force_threshold,
            "brute_force_window_minutes": config.brute_force_window_minutes,
            "spraying_user_threshold": config.spraying_user_threshold,
            "spraying_window_minutes": config.spraying_window_minutes,
            "success_after_failures_threshold":
                config.success_after_failures_threshold,
            "success_after_failures_window_minutes":
                config.success_after_failures_window_minutes,
            "rapid_source_window_minutes": config.rapid_source_window_minutes,
        },
        "findings": [item.to_dict() for item in findings],
        "disclaimer": DISCLAIMER,
    }


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=False) + "\n"


def _escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines: list[str] = [
        "# SOC Log Triage Report",
        "",
        f"- Tool: `soc-log-triage` {report['version']}",
        f"- Sources: {', '.join(report['sources']) or '(none)'}",
        f"- Events parsed: {summary['events_parsed']} "
        f"(lines skipped: {summary['lines_skipped']})",
        f"- Event range: {summary['first_event'] or '-'} to "
        f"{summary['last_event'] or '-'}",
        f"- Findings: {summary['findings']}",
        "",
        "## Summary by severity",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity, count in summary["findings_by_severity"].items():
        lines.append(f"| {severity} | {count} |")

    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines += [
            "No findings matched the configured thresholds. That means the "
            "supplied logs contained no pattern these rules look for — it is "
            "not evidence that the systems are clean.",
            "",
        ]
    for index, finding in enumerate(report["findings"], start=1):
        techniques = ", ".join(
            f"{item['technique_id']} {item['technique']}"
            for item in finding["mitre_attack"]
        ) or "not mapped"
        lines += [
            f"### {index}. [{finding['severity'].upper()}] "
            f"{_escape_cell(finding['title'])}",
            "",
            f"- Rule: `{finding['rule_id']}` (score {finding['score']}/100)",
            f"- Window: {finding['first_seen']} to {finding['last_seen']} "
            f"({finding['event_count']} event(s))",
        ]
        if finding["users"]:
            lines.append(f"- Users: {', '.join(finding['users'])}")
        if finding["source_ips"]:
            lines.append(f"- Source IPs: {', '.join(finding['source_ips'])}")
        lines += [
            f"- MITRE ATT&CK: {techniques}",
            "",
            finding["description"],
            "",
            f"**Recommended next step:** {finding['recommendation']}",
            "",
            "<details><summary>Evidence</summary>",
            "",
            "```text",
            *finding["evidence"],
            "```",
            "",
            "</details>",
            "",
        ]
    lines += ["---", "", f"_{report['disclaimer']}_", ""]
    return "\n".join(lines)
