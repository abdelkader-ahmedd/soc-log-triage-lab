"""Detection rules over normalized authentication events.

Every rule is a transparent threshold over a sliding time window.  Findings
are triage signals for a human analyst: they say "this pattern is worth a
look", never "this account is compromised".  In particular the rapid
source-change rule is *not* impossible-travel detection — this tool has no
geolocation data and makes no claim about where an address is.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from itertools import combinations
from typing import Iterable

from .mitre import techniques_for
from .models import AuthEvent, Finding
from .scoring import score_finding, severity_for_score

MAX_EVIDENCE_LINES = 12


@dataclass(frozen=True)
class DetectorConfig:
    """Thresholds for every rule.  Defaults suit the bundled samples."""

    brute_force_threshold: int = 5
    brute_force_window_minutes: int = 10
    spraying_user_threshold: int = 5
    spraying_window_minutes: int = 10
    success_after_failures_threshold: int = 3
    success_after_failures_window_minutes: int = 30
    rapid_source_window_minutes: int = 30

    def validate(self) -> None:
        for name, value in vars(self).items():
            if not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer, got {value!r}")


def _evidence(events: list[AuthEvent]) -> tuple[str, ...]:
    lines = [event.raw or event.message for event in events]
    if len(lines) > MAX_EVIDENCE_LINES:
        omitted = len(lines) - MAX_EVIDENCE_LINES
        lines = lines[:MAX_EVIDENCE_LINES] + [f"... ({omitted} more event(s) omitted)"]
    return tuple(lines)


def _finding(rule_id: str, title: str, events: list[AuthEvent],
             description: str, recommendation: str, threshold: int,
             user: str | None = None, source_ip: str | None = None,
             users: tuple[str, ...] = (),
             source_ips: tuple[str, ...] = ()) -> Finding:
    score = score_finding(rule_id, len(events), threshold)
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity_for_score(score),
        score=score,
        description=description,
        recommendation=recommendation,
        first_seen=events[0].timestamp,
        last_seen=events[-1].timestamp,
        event_count=len(events),
        user=user,
        source_ip=source_ip,
        users=users,
        source_ips=source_ips,
        mitre_techniques=techniques_for(rule_id),
        evidence=_evidence(events),
    )


def _densest_window(events: list[AuthEvent], window: timedelta,
                    key_count=None) -> list[AuthEvent]:
    """Return the largest subset of sorted events inside one window.

    ``key_count`` optionally scores a window by something other than its
    length (used for password spraying, where distinct users matter).
    Ties resolve to the earliest window so results are deterministic.
    """

    best: list[AuthEvent] = []
    best_score = -1
    left = 0
    for right, event in enumerate(events):
        while event.timestamp - events[left].timestamp > window:
            left += 1
        candidate = events[left:right + 1]
        score = key_count(candidate) if key_count else len(candidate)
        if score > best_score:
            best, best_score = candidate, score
    return best


def detect_brute_force(events: list[AuthEvent],
                       config: DetectorConfig) -> list[Finding]:
    """Many failures for one account from one source in a short window."""

    groups: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "auth_failure" and event.user and event.source_ip:
            groups[(event.user, event.source_ip)].append(event)

    findings = []
    window = timedelta(minutes=config.brute_force_window_minutes)
    for (user, source_ip), group in sorted(groups.items()):
        burst = _densest_window(group, window)
        if len(burst) >= config.brute_force_threshold:
            findings.append(_finding(
                "brute_force",
                f"Possible brute force against '{user}'",
                burst,
                f"{len(burst)} failed logins for '{user}' from {source_ip} "
                f"within {config.brute_force_window_minutes} minutes "
                f"(threshold {config.brute_force_threshold}).",
                "Confirm whether the account owner was signing in, check for "
                "a later success from this source, and consider rate limiting "
                "or MFA enforcement for the exposed service.",
                threshold=config.brute_force_threshold,
                user=user, source_ip=source_ip,
                users=(user,), source_ips=(source_ip,),
            ))
    return findings


def detect_password_spraying(events: list[AuthEvent],
                             config: DetectorConfig) -> list[Finding]:
    """Failures from one source spread across many distinct accounts."""

    groups: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "auth_failure" and event.user and event.source_ip:
            groups[event.source_ip].append(event)

    findings = []
    window = timedelta(minutes=config.spraying_window_minutes)
    for source_ip, group in sorted(groups.items()):
        burst = _densest_window(
            group, window,
            key_count=lambda items: len({item.user for item in items}),
        )
        users = tuple(sorted({item.user for item in burst if item.user}))
        if len(users) >= config.spraying_user_threshold:
            findings.append(_finding(
                "password_spraying",
                f"Possible password spraying from {source_ip}",
                burst,
                f"Failed logins for {len(users)} distinct accounts "
                f"({', '.join(users)}) from {source_ip} within "
                f"{config.spraying_window_minutes} minutes "
                f"(threshold {config.spraying_user_threshold} accounts).",
                "Check whether any targeted account later succeeded from "
                "this source, review password policy / MFA coverage, and "
                "consider blocking or throttling the source at the edge.",
                threshold=config.spraying_user_threshold,
                source_ip=source_ip, users=users, source_ips=(source_ip,),
            ))
    return findings


def detect_success_after_failures(events: list[AuthEvent],
                                  config: DetectorConfig) -> list[Finding]:
    """A success shortly after repeated failures for the same account."""

    failures: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "auth_failure" and event.user:
            failures[event.user].append(event)

    findings = []
    window = timedelta(minutes=config.success_after_failures_window_minutes)
    reported: set[tuple[str, str]] = set()
    for event in events:
        if event.event_type != "auth_success" or not event.user:
            continue
        prior = [item for item in failures.get(event.user, [])
                 if event.timestamp - window <= item.timestamp < event.timestamp]
        if len(prior) < config.success_after_failures_threshold:
            continue
        # One finding per user (the earliest qualifying success) keeps
        # reports readable when a user signs in several times after the
        # same failure burst.
        key = (event.user, "")
        if key in reported:
            continue
        reported.add(key)
        same_source = [item for item in prior
                       if event.source_ip and item.source_ip == event.source_ip]
        source_note = (
            f" {len(same_source)} of those failures came from the same "
            f"source ({event.source_ip}) as the success."
            if same_source else
            " None of those failures came from the same source as the success."
        )
        findings.append(_finding(
            "success_after_failures",
            f"Successful login for '{event.user}' after repeated failures",
            prior + [event],
            f"'{event.user}' signed in successfully after {len(prior)} "
            f"failed attempts in the preceding "
            f"{config.success_after_failures_window_minutes} minutes."
            + source_note,
            "Verify the sign-in with the account owner. If it was not "
            "expected, treat the account as potentially compromised: reset "
            "credentials, revoke sessions, and review activity after the "
            "success.",
            threshold=config.success_after_failures_threshold,
            user=event.user, source_ip=event.source_ip,
            users=(event.user,),
            source_ips=tuple(sorted({item.source_ip for item in prior + [event]
                                      if item.source_ip})),
        ))
    return findings


def detect_rapid_source_change(events: list[AuthEvent],
                               config: DetectorConfig) -> list[Finding]:
    """Successful logins for one account from different sources, close in time.

    This is deliberately *not* called impossible travel: without location
    data, VPN use, NAT, mobile networks and shared accounts are all ordinary
    explanations.  The finding only asks an analyst to look.
    """

    successes: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "auth_success" and event.user and event.source_ip:
            successes[event.user].append(event)

    findings = []
    window = timedelta(minutes=config.rapid_source_window_minutes)
    for user, group in sorted(successes.items()):
        involved: list[AuthEvent] = []
        for first, second in combinations(group, 2):
            if first.source_ip == second.source_ip:
                continue
            if second.timestamp - first.timestamp <= window:
                for item in (first, second):
                    if item not in involved:
                        involved.append(item)
        if not involved:
            continue
        involved.sort(key=lambda item: item.timestamp)
        source_ips = tuple(sorted({item.source_ip for item in involved
                                    if item.source_ip}))
        findings.append(_finding(
            "rapid_source_change",
            f"Rapid source change for '{user}'",
            involved,
            f"'{user}' had successful logins from {len(source_ips)} "
            f"different sources ({', '.join(source_ips)}) within "
            f"{config.rapid_source_window_minutes} minutes. This is a "
            "review signal only: VPNs, NAT, mobile networks and shared "
            "accounts can all explain it, and this tool has no location "
            "data to judge whether travel between the sources was possible.",
            "Confirm the sign-ins with the account owner and check whether "
            "either source is a known VPN/NAT egress before escalating.",
            threshold=2,
            user=user, users=(user,), source_ips=source_ips,
        ))
    return findings


_PRIVILEGE_TITLES = {
    "sudo_command": "Sudo command executed",
    "root_session": "Root session opened",
    "user_created": "New local user created",
    "group_membership_change": "Group membership changed",
}
_PRIVILEGED_GROUPS = {"sudo", "admin", "wheel", "administrators", "root"}


def detect_privilege_signals(events: list[AuthEvent],
                             config: DetectorConfig) -> list[Finding]:
    """Sudo use, root sessions, new accounts, privileged group changes.

    These are signals, not violations: administrators do all of these
    legitimately.  Each event becomes its own finding so an analyst can
    disposition them one by one against change records.
    """

    findings = []
    for event in events:
        if event.event_type not in _PRIVILEGE_TITLES:
            continue
        if event.event_type == "group_membership_change":
            group = event.details.get("group", "")
            if group.lower() not in _PRIVILEGED_GROUPS:
                continue
            description = (f"Account '{event.user}' was added to the "
                           f"privileged group '{group}'.")
        elif event.event_type == "sudo_command":
            command = event.details.get("command", "(command not recorded)")
            description = (f"'{event.actor or 'unknown'}' ran a command via "
                           f"sudo as '{event.user or 'root'}': {command}.")
        elif event.event_type == "root_session":
            description = (f"A session was opened for root"
                           + (f" by '{event.actor}'" if event.actor else "")
                           + ".")
        else:  # user_created
            description = f"A new local user account '{event.user}' was created."
        findings.append(_finding(
            "privilege_escalation_signal",
            _PRIVILEGE_TITLES[event.event_type],
            [event],
            description + " This can be routine administration; it is "
            "reported so it can be matched against an approved change.",
            "Match this event to a change record or the administrator who "
            "performed it. Investigate further if it follows suspicious "
            "sign-ins for the same account.",
            threshold=1,
            user=event.user,
            users=tuple(item for item in (event.user,) if item),
            source_ip=event.source_ip,
            source_ips=tuple(item for item in (event.source_ip,) if item),
        ))
    return findings


ALL_DETECTORS = (
    detect_brute_force,
    detect_password_spraying,
    detect_success_after_failures,
    detect_rapid_source_change,
    detect_privilege_signals,
)


def run_detectors(events: Iterable[AuthEvent],
                  config: DetectorConfig | None = None) -> list[Finding]:
    """Run every rule and return findings sorted for triage.

    Sort order: score descending, then first-seen, then rule id — fully
    deterministic for a given input.
    """

    config = config or DetectorConfig()
    config.validate()
    ordered = sorted(events, key=lambda item: item.timestamp)
    findings: list[Finding] = []
    for detector in ALL_DETECTORS:
        findings.extend(detector(ordered, config))
    findings.sort(key=lambda item: (-item.score, item.first_seen, item.rule_id,
                                    item.user or "", item.source_ip or ""))
    return findings
