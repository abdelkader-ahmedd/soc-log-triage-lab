"""MITRE ATT&CK mapping for the detection rules in this lab.

Mappings are analyst aids, not proof that a technique was used.  A finding
means the observed pattern is *consistent with* the technique and deserves
review in context.
"""

from __future__ import annotations

# rule_id -> tuple of technique records
MITRE_BY_RULE: dict[str, tuple[dict[str, str], ...]] = {
    "brute_force": (
        {
            "technique_id": "T1110.001",
            "technique": "Brute Force: Password Guessing",
            "tactic": "Credential Access",
        },
    ),
    "password_spraying": (
        {
            "technique_id": "T1110.003",
            "technique": "Brute Force: Password Spraying",
            "tactic": "Credential Access",
        },
    ),
    "success_after_failures": (
        {
            "technique_id": "T1110",
            "technique": "Brute Force",
            "tactic": "Credential Access",
        },
        {
            "technique_id": "T1078",
            "technique": "Valid Accounts",
            "tactic": "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
        },
    ),
    "rapid_source_change": (
        {
            "technique_id": "T1078",
            "technique": "Valid Accounts",
            "tactic": "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
        },
    ),
    "privilege_escalation_signal": (
        {
            "technique_id": "T1548.003",
            "technique": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
            "tactic": "Privilege Escalation, Defense Evasion",
        },
        {
            "technique_id": "T1136.001",
            "technique": "Create Account: Local Account",
            "tactic": "Persistence",
        },
    ),
}


def techniques_for(rule_id: str) -> tuple[dict[str, str], ...]:
    """Return copies of the ATT&CK records for a rule (empty if unmapped)."""

    return tuple(dict(item) for item in MITRE_BY_RULE.get(rule_id, ()))
