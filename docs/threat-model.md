# Threat model

Scope: an offline, single-user lab tool that reads log files named on the
command line and writes a report to stdout or one chosen file.

## Assets

- The log files themselves (usernames, source addresses, sudo commands).
- The generated report, which quotes evidence lines and is therefore as
  sensitive as the logs it came from.
- The integrity of the analyst's conclusion: a tool that silently drops
  malformed input could make a bad situation look clean.

## Threats and mitigations

| Threat | Mitigation in this tool |
| --- | --- |
| Malicious log content (crafted lines, huge fields) | Anchored regex parsing and `json.loads` only; no `eval`, shell, or pickle. Evidence per finding is capped at 12 lines. |
| Silent data loss hiding an attack | Unrecognized lines are counted (`lines_skipped`) and shown in every report; malformed JSON aborts with an error instead of an empty report. An empty result explicitly says it is not evidence the systems are clean. |
| Report leaking operational detail | No network calls, no telemetry, no credentials. `.gitignore` excludes generated reports and local `*.log` files so they are not committed by accident. |
| Over-trusting findings | Every finding is worded as a signal with a verification step; rapid source change never claims impossible travel; scores are documented as an ordering aid, not risk. |
| Tampered logs | **Not mitigated.** If an attacker edits logs before collection, detection over those logs cannot be trusted. Forward logs to a system the host cannot rewrite. |

## Out of scope

Real-time streaming/alerting, response actions (blocking, disabling
accounts), log collection, and identity-provider data. The tool supports a
human decision; it does not make one.
