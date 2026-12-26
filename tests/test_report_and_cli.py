import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from soc_log_triage.cli import main
from soc_log_triage.detectors import run_detectors
from soc_log_triage.parsers import parse_file
from soc_log_triage.report import build_report, render_json, render_markdown
from soc_log_triage.scoring import score_finding, severity_for_score

ROOT = Path(__file__).resolve().parents[1]
AUTH_LOG = ROOT / "examples" / "auth.log"
EVENTS_JSON = ROOT / "examples" / "events.json"


class ScoringTests(unittest.TestCase):
    def test_score_caps_at_100(self):
        self.assertEqual(score_finding("success_after_failures", 10_000, 3), 100)

    def test_severity_bands(self):
        self.assertEqual(severity_for_score(90), "critical")
        self.assertEqual(severity_for_score(70), "high")
        self.assertEqual(severity_for_score(50), "medium")
        self.assertEqual(severity_for_score(10), "low")
        self.assertEqual(severity_for_score(0), "info")

    def test_negative_count_rejected(self):
        with self.assertRaises(ValueError):
            score_finding("brute_force", -1)


class ExampleDataTests(unittest.TestCase):
    """The bundled samples must trigger every rule, deterministically."""

    def test_auth_log_triggers_every_rule(self):
        result = parse_file(AUTH_LOG)
        findings = run_detectors(result.events)
        found = {finding.rule_id for finding in findings}
        self.assertEqual(found, {
            "brute_force", "password_spraying", "success_after_failures",
            "rapid_source_change", "privilege_escalation_signal",
        })
        self.assertEqual(result.skipped_lines, 1)  # the CRON line

    def test_json_example_triggers_expected_rules(self):
        result = parse_file(EVENTS_JSON)
        found = {finding.rule_id for finding in run_detectors(result.events)}
        self.assertEqual(found, {"brute_force", "success_after_failures",
                                 "privilege_escalation_signal"})

    def test_report_is_deterministic(self):
        result = parse_file(AUTH_LOG)
        findings = run_detectors(result.events)
        first = render_json(build_report(result.events, findings,
                                         sources=["auth.log"]))
        second = render_json(build_report(result.events, findings,
                                          sources=["auth.log"]))
        self.assertEqual(first, second)
        parsed = json.loads(first)
        self.assertEqual(parsed["summary"]["findings"], len(findings))
        self.assertIn("not proof of compromise", parsed["disclaimer"])

    def test_markdown_report_contents(self):
        result = parse_file(AUTH_LOG)
        report = build_report(result.events, run_detectors(result.events),
                              sources=["auth.log"], skipped_lines=1)
        markdown = render_markdown(report)
        self.assertIn("# SOC Log Triage Report", markdown)
        self.assertIn("T1110.001", markdown)
        self.assertIn("T1110.003", markdown)
        self.assertIn("Recommended next step", markdown)

    def test_empty_report_says_no_findings_not_clean(self):
        markdown = render_markdown(build_report([], []))
        self.assertIn("not evidence that the systems are clean", markdown)


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_analyze_json_to_stdout(self):
        code, out, _ = self.run_cli(["analyze", str(AUTH_LOG)])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["tool"], "soc-log-triage")
        self.assertGreater(report["summary"]["findings"], 0)

    def test_analyze_markdown_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.md"
            code, _, err = self.run_cli(
                ["analyze", str(AUTH_LOG), str(EVENTS_JSON),
                 "--format", "markdown", "--output", str(target)])
            self.assertEqual(code, 0)
            self.assertIn("Wrote markdown report", err)
            self.assertIn("SOC Log Triage Report",
                          target.read_text(encoding="utf-8"))

    def test_fail_on_high_exits_1(self):
        code, _, _ = self.run_cli(["analyze", str(AUTH_LOG),
                                   "--fail-on", "high"])
        self.assertEqual(code, 1)

    def test_missing_input_exits_2(self):
        code, _, err = self.run_cli(["analyze", "does-not-exist.log"])
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_invalid_threshold_exits_2(self):
        code, _, err = self.run_cli(["analyze", str(AUTH_LOG),
                                     "--brute-force-threshold", "0"])
        self.assertEqual(code, 2)
        self.assertIn("positive integer", err)

    def test_help_exits_0(self):
        with self.assertRaises(SystemExit) as caught:
            with redirect_stdout(io.StringIO()):
                main(["--help"])
        self.assertEqual(caught.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
