# Detection rules

All rules run over normalized `AuthEvent` records sorted by timestamp.
Windows are sliding: a rule looks for the densest set of matching events
inside any window of the configured length, not fixed clock buckets, so a
burst split across an hour boundary is still seen as one burst.

| Rule | Grouping | Default | Notes |
| --- | --- | --- | --- |
| `brute_force` | user + source IP | 5 failures / 10 min | Only failures with both a user and a source count. |
| `password_spraying` | source IP | 5 distinct users / 10 min | Scored by distinct users in the window, so one noisy account cannot trigger it alone. |
| `success_after_failures` | user | success after 3 failures / 30 min look-back | Earliest qualifying success per user only; the report states how many failures shared the success's source. |
| `rapid_source_change` | user | 2+ sources, successes within 30 min | Review signal only — no geolocation, no impossible-travel claim. |
| `privilege_escalation_signal` | single event | sudo / root session / new user / privileged group | One finding per event so each can be matched to a change record. Non-privileged group changes are ignored. |

## Tuning guidance

- Raise `--brute-force-threshold` on hosts where users routinely mistype
  or where a service account retries with a stale credential; investigate
  that account rather than silencing the rule entirely.
- Lower `--spraying-user-threshold` for small user populations, where five
  distinct targeted accounts may be most of the directory.
- Widen `--rapid-source-window` only with care: the wider the window, the
  more ordinary VPN/NAT movement it captures.
- Thresholds used for a run are embedded in the JSON report (`config`), so
  two reports can be compared honestly.

## Known blind spots

- Attacks slower than the windows (for example one guess per hour) are
  invisible to threshold rules.
- Failures without a source address (some PAM messages) cannot join the
  brute-force or spraying groupings.
- Successful publickey logins after password failures still count as a
  success-after-failures; the evidence lines let the analyst see the
  method difference.
