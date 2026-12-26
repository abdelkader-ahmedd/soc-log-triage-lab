import unittest
from datetime import datetime, timedelta, timezone

from soc_log_triage.detectors import DetectorConfig, run_detectors
from soc_log_triage.models import AuthEvent

BASE = datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)


def event(minutes, event_type="auth_failure", user="alice",
          ip="203.0.113.10", **kwargs):
    return AuthEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        event_type=event_type, user=user, source_ip=ip,
        success=event_type == "auth_success",
        raw=f"event-{event_type}-{user}-{minutes}", **kwargs,
    )


def rules(findings):
    return [finding.rule_id for finding in findings]


class BruteForceTests(unittest.TestCase):
    def test_threshold_boundary(self):
        four = [event(i) for i in range(4)]
        five = [event(i) for i in range(5)]
        self.assertNotIn("brute_force", rules(run_detectors(four)))
        self.assertIn("brute_force", rules(run_detectors(five)))

    def test_failures_outside_window_do_not_combine(self):
        spread = [event(i * 10) for i in range(6)]  # one per 10 minutes
        self.assertNotIn("brute_force", rules(run_detectors(spread)))

    def test_different_sources_do_not_combine(self):
        events = [event(i, ip=f"203.0.113.{10 + i}") for i in range(6)]
        self.assertNotIn("brute_force", rules(run_detectors(events)))

    def test_custom_threshold(self):
        config = DetectorConfig(brute_force_threshold=3)
        findings = run_detectors([event(i) for i in range(3)], config)
        self.assertIn("brute_force", rules(findings))

    def test_invalid_config_rejected(self):
        with self.assertRaises(ValueError):
            run_detectors([], DetectorConfig(brute_force_threshold=0))


class SprayingTests(unittest.TestCase):
    def test_distinct_users_trigger(self):
        events = [event(i, user=f"user{i}") for i in range(6)]
        findings = run_detectors(events)
        spraying = [f for f in findings if f.rule_id == "password_spraying"]
        self.assertEqual(len(spraying), 1)
        self.assertEqual(len(spraying[0].users), 6)

    def test_same_user_repeatedly_is_not_spraying(self):
        events = [event(i) for i in range(8)]
        self.assertNotIn("password_spraying", rules(run_detectors(events)))


class SuccessAfterFailuresTests(unittest.TestCase):
    def test_success_after_three_failures(self):
        events = [event(i) for i in range(3)] + [event(5, "auth_success")]
        findings = [f for f in run_detectors(events)
                    if f.rule_id == "success_after_failures"]
        self.assertEqual(len(findings), 1)
        self.assertIn("same source", findings[0].description)

    def test_old_failures_outside_window_ignored(self):
        events = [event(i) for i in range(4)] + [event(90, "auth_success")]
        self.assertNotIn("success_after_failures",
                         rules(run_detectors(events)))

    def test_only_earliest_qualifying_success_reported(self):
        events = ([event(i) for i in range(4)]
                  + [event(5, "auth_success"), event(6, "auth_success",
                                                       ip="192.0.2.9")])
        findings = [f for f in run_detectors(events)
                    if f.rule_id == "success_after_failures"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].source_ip, "203.0.113.10")


class RapidSourceChangeTests(unittest.TestCase):
    def test_two_sources_close_in_time(self):
        events = [event(0, "auth_success", ip="192.0.2.10"),
                  event(14, "auth_success", ip="203.0.113.10")]
        findings = [f for f in run_detectors(events)
                    if f.rule_id == "rapid_source_change"]
        self.assertEqual(len(findings), 1)
        # Wording must not claim impossible travel.
        self.assertIn("no location data", findings[0].description)

    def test_same_source_is_not_a_finding(self):
        events = [event(0, "auth_success"), event(5, "auth_success")]
        self.assertNotIn("rapid_source_change", rules(run_detectors(events)))

    def test_sources_far_apart_in_time_are_not_a_finding(self):
        events = [event(0, "auth_success", ip="192.0.2.10"),
                  event(240, "auth_success", ip="203.0.113.10")]
        self.assertNotIn("rapid_source_change", rules(run_detectors(events)))


class PrivilegeSignalTests(unittest.TestCase):
    def test_each_signal_type_reported(self):
        events = [
            event(0, "sudo_command", user="root", actor="alice",
                  details={"command": "/usr/bin/id"}),
            event(1, "root_session", user="root", actor="alice"),
            event(2, "user_created", user="backupadmin"),
            event(3, "group_membership_change", user="backupadmin",
                  details={"group": "sudo"}),
        ]
        findings = [f for f in run_detectors(events)
                    if f.rule_id == "privilege_escalation_signal"]
        self.assertEqual(len(findings), 4)

    def test_non_privileged_group_change_ignored(self):
        events = [event(0, "group_membership_change", user="alice",
                        details={"group": "developers"})]
        self.assertEqual(run_detectors(events), [])

    def test_empty_input_no_findings(self):
        self.assertEqual(run_detectors([]), [])

    def test_findings_sorted_by_score_descending(self):
        events = ([event(i) for i in range(6)]
                  + [event(7, "auth_success")]
                  + [event(20, "auth_success", ip="192.0.2.55")])
        findings = run_detectors(events)
        scores = [finding.score for finding in findings]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(findings[0].rule_id, "success_after_failures")


if __name__ == "__main__":
    unittest.main()
