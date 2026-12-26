"""Parsers for Linux auth-style logs and JSON authentication events.

Supported inputs
----------------
1. Auth-log text lines, in either ISO-8601 or classic syslog timestamp form::

       2026-01-15T10:00:00Z lab-host sshd[101]: Failed password for alice from 203.0.113.10 port 51234 ssh2
       Jan 15 10:00:00 lab-host sshd[101]: Accepted password for alice from 203.0.113.10 port 51234 ssh2

   Classic syslog lines carry no year; ``default_year`` supplies one so
   parsing stays deterministic instead of depending on the current date.

2. JSON: either a top-level list of objects, an object with an ``events``
   list, a single object, or JSON Lines (one object per line).  Field names
   are accepted in several common spellings (``user``/``username``,
   ``source_ip``/``src_ip``/``ip``, ``timestamp``/``ts``/``time`` ...).

Unrecognized auth-log lines are skipped and counted, never guessed at.
Malformed JSON raises :class:`ValueError` so a broken export fails loudly
instead of silently producing an empty report.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .models import AuthEvent

# ---------------------------------------------------------------------------
# Auth-log parsing
# ---------------------------------------------------------------------------

_ISO_PREFIX = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<host>\S+)\s+(?P<service>[A-Za-z0-9_.-]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)
_SYSLOG_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<service>[A-Za-z0-9_.-]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

_FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
_INVALID_USER = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port \d+)?"
)
_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)
_SUDO = re.compile(
    r"^\s*(?P<actor>\S+)\s*:\s*TTY=\S+\s*;\s*PWD=\S+\s*;\s*"
    r"USER=(?P<user>\S+)\s*;\s*COMMAND=(?P<command>.*)$"
)
_SESSION_OPENED = re.compile(
    r"session opened for user (?P<user>[^\s(]+)(?:\(uid=\d+\))? by "
    r"(?P<actor>[^\s(]+)(?:\(uid=\d+\))?$"
)
_NEW_USER = re.compile(
    r"new user: name=(?P<user>[^,]+), UID=\d+"
)
_USERADD = re.compile(r"useradd(?:\[\d+\])?:.*\bname=(?P<user>[^,\s]+)")
_GROUP_ADD = re.compile(
    r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'"
)
_AUTH_FAILURE_GENERIC = re.compile(
    r"authentication failure;.*\buser=(?P<user>\S+)"
)


def _parse_iso_timestamp(text: str) -> datetime:
    cleaned = text.strip().replace("Z", "+00:00")
    # Accept a space instead of 'T' and offsets written as +0000.
    cleaned = cleaned.replace(" ", "T", 1)
    match = re.search(r"([+-]\d{2})(\d{2})$", cleaned)
    if match and ":" not in cleaned[match.start():]:
        cleaned = cleaned[: match.start()] + match.group(1) + ":" + match.group(2)
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_timestamp(value: Any) -> datetime:
    """Parse an ISO-8601 string or epoch seconds/milliseconds value."""

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = float(value)
        # Values far in the future as seconds are almost certainly millis.
        if seconds > 10_000_000_000:
            seconds /= 1000.0
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if re.fullmatch(r"\d+(?:\.\d+)?", text):
            return parse_timestamp(float(text))
        return _parse_iso_timestamp(text)
    raise ValueError(f"unsupported timestamp value: {value!r}")


def parse_auth_log_line(line: str, default_year: int = 2026) -> AuthEvent | None:
    """Parse one auth-log line, or return ``None`` if it is not recognized."""

    raw = line.rstrip("\n")
    text = raw.strip()
    if not text or text.startswith("#"):
        return None

    iso = _ISO_PREFIX.match(text)
    if iso:
        try:
            timestamp = _parse_iso_timestamp(iso.group("ts"))
        except ValueError:
            return None
        host, service, message = iso.group("host"), iso.group("service"), iso.group("message")
    else:
        syslog = _SYSLOG_PREFIX.match(text)
        if not syslog or syslog.group("month") not in _MONTHS:
            return None
        hour, minute, second = (int(part) for part in syslog.group("time").split(":"))
        try:
            timestamp = datetime(
                default_year,
                _MONTHS[syslog.group("month")],
                int(syslog.group("day")),
                hour, minute, second,
                tzinfo=timezone.utc,
            )
        except ValueError:
            return None
        host = syslog.group("host")
        service = syslog.group("service")
        message = syslog.group("message")

    common = dict(timestamp=timestamp, host=host, service=service,
                  message=message, raw=raw)

    match = _FAILED.search(message)
    if match:
        return AuthEvent(event_type="auth_failure", user=match.group("user"),
                         source_ip=match.group("ip"), success=False, **common)
    match = _ACCEPTED.search(message)
    if match:
        return AuthEvent(event_type="auth_success", user=match.group("user"),
                         source_ip=match.group("ip"), success=True, **common)
    match = _INVALID_USER.search(message)
    if match:
        return AuthEvent(event_type="auth_failure", user=match.group("user"),
                         source_ip=match.group("ip"), success=False,
                         details={"reason": "invalid_user"}, **common)
    if service == "sudo":
        match = _SUDO.search(message)
        if match:
            return AuthEvent(
                event_type="sudo_command", user=match.group("user"),
                actor=match.group("actor"), success=True,
                details={"command": match.group("command").strip()}, **common,
            )
    match = _SESSION_OPENED.search(message)
    if match:
        user = match.group("user")
        return AuthEvent(
            event_type="root_session" if user == "root" else "session_opened",
            user=user, actor=match.group("actor"), success=True, **common,
        )
    match = _NEW_USER.search(message) or _USERADD.search(message)
    if match:
        return AuthEvent(event_type="user_created", user=match.group("user"),
                         success=True, **common)
    match = _GROUP_ADD.search(message)
    if match:
        return AuthEvent(
            event_type="group_membership_change", user=match.group("user"),
            success=True, details={"group": match.group("group")}, **common,
        )
    match = _AUTH_FAILURE_GENERIC.search(message)
    if match:
        return AuthEvent(event_type="auth_failure", user=match.group("user"),
                         success=False, **common)
    return None


@dataclass(frozen=True)
class ParseResult:
    events: tuple[AuthEvent, ...]
    skipped_lines: int = 0
    source_name: str = ""


def parse_auth_log_text(text: str, default_year: int = 2026,
                        source_name: str = "") -> ParseResult:
    events: list[AuthEvent] = []
    skipped = 0
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        event = parse_auth_log_line(line, default_year=default_year)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    events.sort(key=lambda item: item.timestamp)
    return ParseResult(tuple(events), skipped, source_name)


# ---------------------------------------------------------------------------
# JSON parsing
# ---------------------------------------------------------------------------

_TYPE_ALIASES = {
    "failed_password": "auth_failure",
    "login_failed": "auth_failure",
    "auth_failure": "auth_failure",
    "authentication_failure": "auth_failure",
    "login_success": "auth_success",
    "successful_login": "auth_success",
    "auth_success": "auth_success",
    "authentication_success": "auth_success",
    "sudo": "sudo_command",
    "sudo_command": "sudo_command",
    "root_session": "root_session",
    "user_created": "user_created",
    "create_user": "user_created",
    "new_user": "user_created",
    "group_membership_change": "group_membership_change",
    "session_opened": "session_opened",
}


def _first(record: dict[str, Any], names: Iterable[str]) -> Any:
    for name in names:
        if name in record and record[name] not in (None, ""):
            return record[name]
    return None


def _coerce_success(record: dict[str, Any], event_type: str) -> bool | None:
    raw = _first(record, ("success", "succeeded", "outcome", "status", "result"))
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        lowered = raw.strip().lower()
        if lowered in {"true", "success", "successful", "accepted", "ok", "allow"}:
            return True
        if lowered in {"false", "failure", "failed", "denied", "reject", "rejected"}:
            return False
    if event_type == "auth_success":
        return True
    if event_type == "auth_failure":
        return False
    return None


def event_from_json_record(record: Any) -> AuthEvent:
    if not isinstance(record, dict):
        raise ValueError(f"JSON event must be an object, got {type(record).__name__}")
    timestamp_raw = _first(record, ("timestamp", "ts", "time", "@timestamp", "event_time"))
    if timestamp_raw is None:
        raise ValueError(f"JSON event is missing a timestamp: {record!r}")
    timestamp = parse_timestamp(timestamp_raw)

    raw_type = str(_first(record, ("event_type", "type", "action", "event")) or "other")
    event_type = _TYPE_ALIASES.get(raw_type.strip().lower().replace(" ", "_")
                                   .replace("-", "_"), "other")
    success = _coerce_success(record, event_type)
    # A generic login record with a known outcome is still classifiable.
    if event_type == "other" and success is True:
        event_type = "auth_success"
    elif event_type == "other" and success is False:
        event_type = "auth_failure"

    details: dict[str, str] = {}
    for key in ("command", "group", "reason", "method"):
        value = record.get(key)
        if value not in (None, ""):
            details[key] = str(value)

    return AuthEvent(
        timestamp=timestamp,
        event_type=event_type,
        user=_string_or_none(_first(record, ("user", "username", "account", "target_user"))),
        actor=_string_or_none(_first(record, ("actor", "source_user", "invoked_by"))),
        source_ip=_string_or_none(
            _first(record, ("source_ip", "src_ip", "ip", "remote_ip", "client_ip"))
        ),
        host=_string_or_none(_first(record, ("host", "hostname"))),
        service=_string_or_none(_first(record, ("service", "process", "program"))),
        success=success,
        message=str(_first(record, ("message", "msg", "description")) or ""),
        raw=json.dumps(record, sort_keys=True, separators=(",", ":")),
        details=details,
    )


def _string_or_none(value: Any) -> str | None:
    if value in (None, ""):
        return None
    return str(value)


def parse_json_text(text: str, source_name: str = "") -> ParseResult:
    stripped = text.strip()
    if not stripped:
        return ParseResult((), 0, source_name)
    records: list[Any]
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        # Fall back to JSON Lines; if that also fails, surface the error.
        records = []
        for number, line in enumerate(stripped.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"invalid JSON on line {number} of {source_name or 'input'}: {exc}"
                ) from exc
    else:
        if isinstance(parsed, list):
            records = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("events"), list):
            records = parsed["events"]
        elif isinstance(parsed, dict):
            records = [parsed]
        else:
            raise ValueError("JSON input must be an object, a list, or JSON Lines")

    events = [event_from_json_record(record) for record in records]
    events.sort(key=lambda item: item.timestamp)
    return ParseResult(tuple(events), 0, source_name)


# ---------------------------------------------------------------------------
# File dispatch
# ---------------------------------------------------------------------------

def parse_text(text: str, source_name: str = "", default_year: int = 2026) -> ParseResult:
    """Auto-detect JSON vs auth-log text from the name and content."""

    lowered = source_name.lower()
    stripped = text.lstrip()
    if lowered.endswith((".json", ".jsonl", ".ndjson")) or stripped.startswith(("{", "[")):
        return parse_json_text(text, source_name=source_name)
    return parse_auth_log_text(text, default_year=default_year, source_name=source_name)


def parse_file(path: str | Path, default_year: int = 2026) -> ParseResult:
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8", errors="replace")
    return parse_text(text, source_name=file_path.name, default_year=default_year)
