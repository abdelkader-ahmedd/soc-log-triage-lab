"""Data models for normalized authentication events and findings.

The tool intentionally uses only the Python standard library.  Events are
normalized into a small, explicit shape so that detection rules do not need
to know whether the original evidence came from a Linux auth log or JSON.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def ensure_utc(value: datetime) -> datetime:
    """Return ``value`` as a timezone-aware UTC datetime.

    Naive timestamps in log files are treated as UTC.  That is a documented
    assumption of this lab tool, not a claim about the source host.  Callers
    that know a source uses another timezone should normalize before import.
    """

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def isoformat_utc(value: datetime | None) -> str | None:
    """Format a datetime deterministically, e.g. ``2026-01-15T10:00:00Z``."""

    if value is None:
        return None
    return ensure_utc(value).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class AuthEvent:
    """One normalized authentication or privilege-related event.

    Attributes:
        timestamp: Event time, normalized to UTC.
        event_type: One of ``auth_failure``, ``auth_success``,
            ``sudo_command``, ``root_session``, ``user_created``,
            ``group_membership_change`` or ``other``.
        user: Account named by the event, if any.
        source_ip: Source address as written in the log, if any.  The tool
            does not geolocate addresses and does not validate reachability.
        host: Hostname from the log line / JSON record, if present.
        service: Service name such as ``sshd`` or ``sudo``, if present.
        success: ``True``/``False`` when the outcome is known, else ``None``.
        message: Human-readable message portion of the record.
        raw: Original line or compact JSON representation, kept as evidence.
        actor: Acting account when different from ``user`` (for example the
            account invoking ``sudo`` or creating another account).
        details: Small structured extras such as a sudo command.  Values are
            kept as strings so reports remain JSON-serializable.
    """

    timestamp: datetime
    event_type: str
    user: str | None = None
    source_ip: str | None = None
    host: str | None = None
    service: str | None = None
    success: bool | None = None
    message: str = ""
    raw: str = ""
    actor: str | None = None
    details: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # frozen=True, so normalize the timestamp via object.__setattr__.
        object.__setattr__(self, "timestamp", ensure_utc(self.timestamp))

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": isoformat_utc(self.timestamp),
            "event_type": self.event_type,
            "user": self.user,
            "actor": self.actor,
            "source_ip": self.source_ip,
            "host": self.host,
            "service": self.service,
            "success": self.success,
            "message": self.message,
            "details": dict(sorted(self.details.items())),
            "raw": self.raw,
        }


@dataclass(frozen=True)
class Finding:
    """A detection result with evidence and analyst guidance."""

    rule_id: str
    title: str
    severity: str
    score: int
    description: str
    recommendation: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    user: str | None = None
    source_ip: str | None = None
    users: tuple[str, ...] = ()
    source_ips: tuple[str, ...] = ()
    mitre_techniques: tuple[dict[str, str], ...] = ()
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "first_seen", ensure_utc(self.first_seen))
        object.__setattr__(self, "last_seen", ensure_utc(self.last_seen))

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "score": self.score,
            "user": self.user,
            "users": list(self.users),
            "source_ip": self.source_ip,
            "source_ips": list(self.source_ips),
            "first_seen": isoformat_utc(self.first_seen),
            "last_seen": isoformat_utc(self.last_seen),
            "event_count": self.event_count,
            "description": self.description,
            "recommendation": self.recommendation,
            "mitre_attack": [dict(item) for item in self.mitre_techniques],
            "evidence": list(self.evidence),
        }
