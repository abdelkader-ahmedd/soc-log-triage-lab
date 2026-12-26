# SOC Log Triage Lab

A small, defensive log-triage tool that parses Linux auth-style logs and
JSON authentication events, applies transparent threshold detection rules,
and produces JSON or Markdown incident-triage reports with MITRE ATT&CK
mapping and evidence lines.

Built by **Abdelkader Ahmed** ([@abdelkader-ahmedd](https://github.com/abdelkader-ahmedd))
as a portfolio/lab project at the intersection of AI-assisted security
tooling and hands-on SOC analysis. It is a learning project, not a product:
there are no users, no deployment claims, and no measured detection
accuracy. The sample data is synthetic, and the value of the project is in
showing the full path from raw log line to analyst-ready finding.

> **Authorized use only.** Run this tool only on logs you own or are
> explicitly permitted to review. It reads local files, makes no network
> calls, and takes no response action.

## The problem

When something looks wrong on a Linux host, the first evidence is usually
`/var/log/auth.log` (or an exported equivalent): hundreds of repetitive
lines where the interesting story — repeated failures, a success right
after them, a new account appearing — is buried. Reading that by eye is
slow and easy to get wrong, especially under time pressure.

This tool answers the first triage questions mechanically and
reproducibly:

- Was an account brute-forced, or were many accounts sprayed from one source?
- Did a login succeed shortly after repeated failures?
- Did an account suddenly succeed from a different source than usual?
- Were there privilege signals — `sudo`, a root session, a new user, a
  privileged group change — that need to be matched to a change record?

Every finding carries its evidence lines, a plain-language explanation, a
recommended next step, and an ATT&CK mapping, so a human analyst can
confirm or dismiss it quickly. Findings are signals, not verdicts.

## What it does

**Inputs**

- Linux auth-log text (ISO-8601 or classic syslog timestamps):
  `sshd` failed/accepted password and publickey, invalid-user attempts,
  `sudo` commands, session-opened lines, `useradd` new-user lines, and
  privileged group-membership changes.
- JSON events: a list, an `{"events": [...]}` wrapper, a single object, or
  JSON Lines, with common field-name aliases (`user`/`username`,
  `source_ip`/`src_ip`/`ip`, `timestamp`/`ts`/`time`, epoch seconds or
  milliseconds).

**Detection rules** (all thresholds configurable from the CLI)

| Rule | Default trigger | ATT&CK |
| --- | --- | --- |
| `brute_force` | ≥5 failures, one user + one source, 10 min | T1110.001 Password Guessing |
| `password_spraying` | failures for ≥5 distinct users from one source, 10 min | T1110.003 Password Spraying |
| `success_after_failures` | success after ≥3 failures for the user in prior 30 min | T1110, T1078 Valid Accounts |
| `rapid_source_change` | successes from ≥2 sources for one user within 30 min | T1078 Valid Accounts |
| `privilege_escalation_signal` | sudo command, root session, new user, privileged group add | T1548.003 Sudo, T1136.001 Create Account |

`rapid_source_change` is deliberately **not** called impossible travel:
the tool has no geolocation data, and VPNs, NAT, mobile networks, and
shared accounts explain most such patterns. The finding asks an analyst to
look; it does not claim travel was impossible.

**Outputs**

- JSON report: summary counts (by severity, rule, event type), the exact
  configuration used, and findings with score, window, users, sources,
  ATT&CK techniques, evidence, and recommendation.
- Markdown report: the same content formatted for an incident ticket or
  notes, with evidence in collapsible sections.
- Deterministic output: the report timestamp derives from the latest
  event, not the wall clock, so re-running on the same file produces
  identical bytes.

**Scoring** is a transparent triage ordering aid, not a probability:
`score = base(rule) + min(20, events over threshold)`, capped at 100, then
banded into info/low/medium/high/critical. The formula lives in
[`scoring.py`](src/soc_log_triage/scoring.py).

## Architecture

```text
 log files (.log / .json)
        │
        ▼
 ┌─────────────┐   normalized    ┌──────────────┐   findings   ┌────────────┐
 │  parsers.py │ ── AuthEvent ─▶ │ detectors.py │ ───────────▶ │ report.py  │
 │ auth + JSON │                 │ 5 rules,     │              │ JSON /     │
 └─────────────┘                 │ sliding      │              │ Markdown   │
                                 │ windows      │              └────────────┘
                                 └──────┬───────┘
                          scoring.py    │    mitre.py
                       (severity)       │  (ATT&CK map)
                                        ▼
                                   cli.py  (argparse, exit codes)
```

```text
src/soc_log_triage/
  __init__.py     public API + version
  __main__.py     python3 -m soc_log_triage
  models.py       AuthEvent / Finding dataclasses
  parsers.py      auth-log + JSON parsing, timestamp handling
  detectors.py    the five detection rules (sliding windows)
  scoring.py      score formula + severity bands
  mitre.py        rule → ATT&CK technique mapping
  report.py       JSON / Markdown rendering
  cli.py          argparse CLI, --fail-on exit-code gate
examples/         synthetic sample logs (RFC 5737 documentation IPs)
tests/            unittest suite (parsers, detectors, report, CLI)
docs/             detection-rule notes and threat model
```

Python 3.11+ standard library only — no third-party dependencies, nothing
to install, no network access at runtime.

## Quick start

```bash
git clone https://github.com/abdelkader-ahmedd/soc-log-triage-lab.git
cd soc-log-triage-lab

# JSON report on the bundled synthetic auth log
PYTHONPATH=src python3 -m soc_log_triage analyze examples/auth.log

# Markdown report combining both samples, written to a file
PYTHONPATH=src python3 -m soc_log_triage analyze examples/auth.log \
    examples/events.json --format markdown --output report.md

# Tune thresholds, and fail (exit 1) if anything is high severity or above
PYTHONPATH=src python3 -m soc_log_triage analyze examples/auth.log \
    --brute-force-threshold 3 --fail-on high

# Full option list
PYTHONPATH=src python3 -m soc_log_triage analyze --help
```

Optionally install it as a console command with `pip install .`
(entry point: `soc-log-triage`), but the `PYTHONPATH=src` form above needs
no installation at all.

### Example output (excerpt)

`PYTHONPATH=src python3 -m soc_log_triage analyze examples/auth.log`
produces 8 findings from the 20 parsed events. Summary section:

```json
{
  "tool": "soc-log-triage",
  "version": "0.1.0",
  "generated_at": "2026-01-15T10:35:00Z",
  "sources": ["auth.log"],
  "summary": {
    "events_parsed": 20,
    "lines_skipped": 1,
    "findings": 8,
    "findings_by_severity": {
      "critical": 0, "high": 6, "medium": 2, "low": 0, "info": 0
    },
    "findings_by_rule": {
      "brute_force": 1,
      "password_spraying": 1,
      "privilege_escalation_signal": 4,
      "rapid_source_change": 1,
      "success_after_failures": 1
    }
  }
}
```

Each finding then includes its evidence, for example the
success-after-failures finding quotes the six failed `sshd` lines for
`alice` followed by the accepted login from the same source, maps to
T1110/T1078, and recommends verifying the sign-in with the account owner
before any containment.

### Running the tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The suite covers parser edge cases (syslog years, timezone offsets,
invalid users, malformed JSON), threshold boundaries, window expiry,
rule interactions, deterministic reporting, and CLI exit codes. CI runs it
on Python 3.11 and 3.12 (`.github/workflows/tests.yml`).

## Security model / threat model

- **Trust boundary:** log files are untrusted input. Parsers use anchored
  regular expressions and `json.loads` only — no `eval`, no shell, no
  deserialization of arbitrary objects. Unrecognized lines are skipped and
  counted; malformed JSON fails loudly instead of yielding an empty report.
- **No network, no secrets:** the tool opens only the files named on the
  command line and optionally writes one report file. It needs no
  credentials and sends nothing anywhere.
- **Evidence handling:** reports quote raw log lines, which may contain
  usernames, source addresses, and sudo commands. Treat reports as
  sensitive operational data; do not publish real reports. The bundled
  examples are synthetic and use RFC 5737 documentation address ranges.
- **What it does not defend against:** an attacker who can edit or delete
  logs before collection defeats any log-based detection, including this
  one. There is no integrity checking, no real-time streaming, and no
  alerting — it is an offline triage aid for logs already collected.
- **False positives are expected:** forgotten passwords, expired keys,
  VPN egress changes, and routine administration all trigger rules by
  design. That is why every finding is worded as a signal with a
  verification step, never as proof of compromise.

More detail: [`docs/threat-model.md`](docs/threat-model.md) and
[`docs/detection-rules.md`](docs/detection-rules.md).

## Limitations

- Threshold rules only — no baselining, anomaly detection, or ML. Slow,
  low-volume attacks under the thresholds will not be flagged.
- A fixed set of auth-log message shapes is recognized; other daemons,
  locales, and log formats (Windows Event Log, cloud audit trails) are out
  of scope for now. Unrecognized lines are counted in the report so the
  gap is visible.
- Classic syslog timestamps have no year or timezone; the tool assumes a
  configurable year (`--default-year`, default 2026) and UTC. Mixed-timezone
  inputs should be normalized before analysis.
- No geolocation, reputation, or allow-list data: a "known good" admin
  source and an unknown source look the same to the rules.
- Scores order findings within one report; they are not calibrated risk
  and should not be compared across environments.

## Roadmap

- [ ] Allow-list file for known admin/VPN source ranges
- [ ] Additional parsers: `journald` JSON export, Windows 4624/4625 CSV
- [ ] Per-rule enable/disable flags and a config file
- [ ] HTML report output
- [ ] Baseline mode: compare a day's findings against a stored profile

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 Abdelkader Ahmed.
