"""Transparent severity scoring.

Scores are a triage ordering aid inside this tool only.  They are not a
probability, not a risk rating for an organization, and not calibrated
against real incident data.  The formula is deliberately simple and visible:

    score = base(rule) + min(count_bonus_cap, max(0, event_count - threshold))
    score is capped at 100.
"""

from __future__ import annotations

BASE_SCORES: dict[str, int] = {
    "brute_force": 60,
    "password_spraying": 65,
    "success_after_failures": 80,
    "rapid_source_change": 45,
    "privilege_escalation_signal": 70,
}

COUNT_BONUS_CAP = 20


def score_finding(rule_id: str, event_count: int, threshold: int = 1) -> int:
    """Compute a 0-100 score for a finding."""

    if event_count < 0:
        raise ValueError("event_count must not be negative")
    base = BASE_SCORES.get(rule_id, 30)
    bonus = min(COUNT_BONUS_CAP, max(0, event_count - max(1, threshold)))
    return min(100, base + bonus)


def severity_for_score(score: int) -> str:
    """Map a score to a severity label."""

    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 1:
        return "low"
    return "info"


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
