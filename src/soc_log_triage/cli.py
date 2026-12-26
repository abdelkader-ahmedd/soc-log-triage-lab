"""Command-line interface.

Examples (from the repository root)::

    PYTHONPATH=src python3 -m soc_log_triage analyze examples/auth.log
    PYTHONPATH=src python3 -m soc_log_triage analyze examples/auth.log \\
        examples/events.json --format markdown --output report.md
    PYTHONPATH=src python3 -m soc_log_triage analyze examples/auth.log \\
        --brute-force-threshold 3 --fail-on high

Exit codes: 0 = ran (and, with ``--fail-on``, nothing at/above that
severity), 1 = ``--fail-on`` threshold met, 2 = usage / input error.
The tool reads only the files named on the command line and makes no
network calls.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .detectors import DetectorConfig, run_detectors
from .parsers import parse_file
from .report import build_report, render_json, render_markdown
from .scoring import SEVERITY_ORDER


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-log-triage",
        description=(
            "Triage Linux auth-style logs and JSON authentication events: "
            "detect brute force, password spraying, success-after-failures, "
            "rapid source changes and privilege-escalation signals, then "
            "emit a JSON or Markdown report. Defensive, authorized use only."
        ),
    )
    parser.add_argument("--version", action="version",
                        version=f"soc-log-triage {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser(
        "analyze",
        help="Analyze one or more log files and print/write a report.",
        description="Analyze auth-log (.log/.txt) and/or JSON event files.",
    )
    analyze.add_argument("inputs", nargs="+", metavar="INPUT",
                         help="Log file(s) to analyze.")
    analyze.add_argument("--format", choices=("json", "markdown"),
                         default="json", help="Report format (default: json).")
    analyze.add_argument("--output", "-o", metavar="PATH",
                         help="Write the report to PATH instead of stdout.")
    analyze.add_argument("--default-year", type=int, default=2026,
                         help="Year assumed for classic syslog timestamps "
                              "that carry none (default: 2026).")
    analyze.add_argument("--brute-force-threshold", type=int, default=5,
                         help="Failures for one user+source that trigger a "
                              "brute-force finding (default: 5).")
    analyze.add_argument("--brute-force-window", type=int, default=10,
                         metavar="MINUTES",
                         help="Brute-force window in minutes (default: 10).")
    analyze.add_argument("--spraying-user-threshold", type=int, default=5,
                         help="Distinct accounts targeted from one source "
                              "that trigger a spraying finding (default: 5).")
    analyze.add_argument("--spraying-window", type=int, default=10,
                         metavar="MINUTES",
                         help="Password-spraying window in minutes (default: 10).")
    analyze.add_argument("--success-after-failures-threshold", type=int,
                         default=3,
                         help="Prior failures that make a success notable "
                              "(default: 3).")
    analyze.add_argument("--success-after-failures-window", type=int,
                         default=30, metavar="MINUTES",
                         help="Look-back window for success-after-failures "
                              "(default: 30).")
    analyze.add_argument("--rapid-source-window", type=int, default=30,
                         metavar="MINUTES",
                         help="Window for rapid source-change detection "
                              "(default: 30).")
    analyze.add_argument(
        "--fail-on", choices=tuple(SEVERITY_ORDER), default=None,
        metavar="SEVERITY",
        help="Exit 1 if any finding is at or above SEVERITY "
             "(info|low|medium|high|critical). Useful in scripts/CI.",
    )
    return parser


def _run_analyze(args: argparse.Namespace) -> int:
    config = DetectorConfig(
        brute_force_threshold=args.brute_force_threshold,
        brute_force_window_minutes=args.brute_force_window,
        spraying_user_threshold=args.spraying_user_threshold,
        spraying_window_minutes=args.spraying_window,
        success_after_failures_threshold=args.success_after_failures_threshold,
        success_after_failures_window_minutes=args.success_after_failures_window,
        rapid_source_window_minutes=args.rapid_source_window,
    )
    try:
        config.validate()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    events = []
    sources: list[str] = []
    skipped = 0
    for name in args.inputs:
        path = Path(name)
        if not path.is_file():
            print(f"error: input file not found: {name}", file=sys.stderr)
            return 2
        try:
            result = parse_file(path, default_year=args.default_year)
        except (OSError, ValueError) as exc:
            print(f"error: could not parse {name}: {exc}", file=sys.stderr)
            return 2
        events.extend(result.events)
        skipped += result.skipped_lines
        sources.append(path.name)

    events.sort(key=lambda item: item.timestamp)
    findings = run_detectors(events, config)
    report = build_report(events, findings, sources=sources,
                          skipped_lines=skipped, config=config)
    rendered = (render_markdown(report) if args.format == "markdown"
                else render_json(report))

    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"error: could not write {args.output}: {exc}",
                  file=sys.stderr)
            return 2
        print(f"Wrote {args.format} report to {args.output} "
              f"({len(findings)} finding(s), {len(events)} event(s)).",
              file=sys.stderr)
    else:
        sys.stdout.write(rendered)

    if args.fail_on:
        floor = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[item.severity] >= floor for item in findings):
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "analyze":
        return _run_analyze(args)
    parser.error(f"unknown command: {args.command}")
    return 2  # pragma: no cover - argparse exits before this


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
