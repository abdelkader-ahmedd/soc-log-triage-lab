import unittest
from datetime import timezone

from soc_log_triage.parsers import (
    parse_auth_log_line,
    parse_auth_log_text,
    parse_json_text,
    parse_text,
    parse_timestamp,
)


class AuthLogParserTests(unittest.TestCase):
    def test_failed_password_iso(self):
        event = parse_auth_log_line(
            "2026-01-15T10:00:00Z lab-host sshd[1010]: Failed password for "
            "alice from 203.0.113.10 port 51110 ssh2"
        )
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, "auth_failure")
        self.assertEqual(event.user, "alice")
        self.assertEqual(event.source_ip, "203.0.113.10")
        self.assertFalse(event.success)
        self.assertEqual(event.timestamp.tzinfo, timezone.utc)

    def test_accepted_publickey_syslog_uses_default_year(self):
        event = parse_auth_log_line(
            "Jan 15 10:06:00 lab-host sshd[1016]: Accepted publickey for "
            "alice from 192.0.2.10 port 51116 ssh2",
            default_year=2026,
        )
        self.assertEqual(event.event_type, "auth_success")
        self.assertTrue(event.success)
        self.assertEqual(event.timestamp.year, 2026)
        self.assertEqual(event.timestamp.month, 1)

    def test_invalid_user_is_failure_with_reason(self):
        event = parse_auth_log_line(
            "2026-01-15T10:35:00Z lab-host sshd[1060]: Invalid user mallory "
            "from 203.0.113.99 port 51460 ssh2"
        )
        self.assertEqual(event.event_type, "auth_failure")
        self.assertEqual(event.details["reason"], "invalid_user")

    def test_sudo_command_captures_actor_and_command(self):
        event = parse_auth_log_line(
            "2026-01-15T10:25:00Z lab-host sudo[1040]: alice : TTY=pts/0 ; "
            "PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"
        )
        self.assertEqual(event.event_type, "sudo_command")
        self.assertEqual(event.actor, "alice")
        self.assertEqual(event.user, "root")
        self.assertEqual(event.details["command"], "/usr/bin/id")

    def test_root_session_with_uid_suffixes(self):
        event = parse_auth_log_line(
            "2026-01-15T10:26:00Z lab-host sudo[1041]: "
            "pam_unix(sudo:session): session opened for user root(uid=0) "
            "by alice(uid=1000)"
        )
        self.assertEqual(event.event_type, "root_session")
        self.assertEqual(event.user, "root")
        self.assertEqual(event.actor, "alice")

    def test_new_user_and_group_change(self):
        created = parse_auth_log_line(
            "2026-01-15T10:30:00Z lab-host useradd[1050]: new user: "
            "name=backupadmin, UID=1005, GID=1005"
        )
        grouped = parse_auth_log_line(
            "2026-01-15T10:31:00Z lab-host usermod[1051]: "
            "add 'backupadmin' to group 'sudo'"
        )
        self.assertEqual(created.event_type, "user_created")
        self.assertEqual(created.user, "backupadmin")
        self.assertEqual(grouped.event_type, "group_membership_change")
        self.assertEqual(grouped.details["group"], "sudo")

    def test_unrecognized_and_blank_lines_are_skipped_and_counted(self):
        result = parse_auth_log_text(
            "# comment\n\n"
            "2026-01-15T10:40:00Z lab-host CRON[1070]: (root) CMD (true)\n"
            "not a log line at all\n"
            "2026-01-15T10:00:00Z lab-host sshd[1]: Failed password for "
            "alice from 203.0.113.10 port 22 ssh2\n"
        )
        self.assertEqual(len(result.events), 1)
        self.assertEqual(result.skipped_lines, 2)

    def test_events_are_sorted_by_timestamp(self):
        result = parse_auth_log_text(
            "2026-01-15T10:05:00Z h sshd[2]: Accepted password for a "
            "from 192.0.2.1 port 22 ssh2\n"
            "2026-01-15T10:00:00Z h sshd[1]: Failed password for a "
            "from 192.0.2.1 port 22 ssh2\n"
        )
        self.assertEqual([e.event_type for e in result.events],
                         ["auth_failure", "auth_success"])

    def test_offset_timestamp_is_normalized_to_utc(self):
        event = parse_auth_log_line(
            "2026-01-15T12:00:00+02:00 lab-host sshd[1]: Accepted password "
            "for alice from 192.0.2.10 port 22 ssh2"
        )
        self.assertEqual(event.timestamp.hour, 10)


class JsonParserTests(unittest.TestCase):
    def test_list_with_alias_field_names(self):
        result = parse_json_text(
            '[{"ts": "2026-01-15T11:00:00Z", "type": "login_failed",'
            ' "username": "svc", "src_ip": "203.0.113.50"}]'
        )
        self.assertEqual(len(result.events), 1)
        self.assertEqual(result.events[0].event_type, "auth_failure")
        self.assertEqual(result.events[0].user, "svc")

    def test_events_wrapper_and_json_lines(self):
        wrapped = parse_json_text(
            '{"events": [{"timestamp": "2026-01-15T11:00:00Z",'
            ' "event_type": "auth_success", "user": "a", "ip": "192.0.2.1"}]}'
        )
        lines = parse_json_text(
            '{"timestamp": "2026-01-15T11:00:00Z", "success": false,'
            ' "user": "a", "ip": "192.0.2.1"}\n'
            '{"timestamp": "2026-01-15T11:01:00Z", "success": true,'
            ' "user": "a", "ip": "192.0.2.1"}\n'
        )
        self.assertEqual(wrapped.events[0].event_type, "auth_success")
        self.assertEqual([e.event_type for e in lines.events],
                         ["auth_failure", "auth_success"])

    def test_epoch_seconds_and_milliseconds(self):
        seconds = parse_timestamp(1768471200)
        millis = parse_timestamp(1768471200000)
        self.assertEqual(seconds, millis)
        self.assertEqual(seconds.tzinfo, timezone.utc)

    def test_malformed_json_raises(self):
        with self.assertRaises(ValueError):
            parse_json_text('{"timestamp": broken}\n{"also": bad}')

    def test_missing_timestamp_raises(self):
        with self.assertRaises(ValueError):
            parse_json_text('[{"event_type": "auth_failure", "user": "a"}]')

    def test_empty_json_is_empty_result(self):
        self.assertEqual(parse_json_text("  ").events, ())

    def test_parse_text_autodetects(self):
        as_json = parse_text('[{"timestamp": "2026-01-15T11:00:00Z",'
                             ' "success": true, "user": "a"}]',
                             source_name="whatever.txt")
        as_log = parse_text(
            "2026-01-15T10:00:00Z h sshd[1]: Failed password for a "
            "from 192.0.2.1 port 22 ssh2", source_name="auth.log")
        self.assertEqual(as_json.events[0].event_type, "auth_success")
        self.assertEqual(as_log.events[0].event_type, "auth_failure")


if __name__ == "__main__":
    unittest.main()
