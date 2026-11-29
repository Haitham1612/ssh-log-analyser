import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ssh_log_analyser import analyse, parse_lines  # noqa: E402


def fails(ip, user, start_sec, count, gap):
    return [
        f"Nov 21 10:{(start_sec + i * gap) // 60:02d}:{(start_sec + i * gap) % 60:02d} "
        f"host sshd[1]: Failed password for {user} from {ip} port 22 ssh2"
        for i in range(count)
    ]


class ParsingTests(unittest.TestCase):
    def test_classic_format(self):
        events, skipped = parse_lines(
            ["Nov  1 09:00:00 host sshd[12]: Failed password for root from 203.0.113.1 port 22 ssh2"], 2026)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].time, datetime(2026, 11, 1, 9, 0, 0))
        self.assertEqual(events[0].user, "root")
        self.assertEqual(skipped, 0)

    def test_iso_format(self):
        events, _ = parse_lines(
            ["2026-11-21T17:24:01.123456+00:00 host sshd[9]: "
             "Accepted publickey for haitham from 10.0.0.5 port 5000 ssh2"], 2026)
        self.assertEqual(events[0].kind, "accepted")
        self.assertEqual(events[0].method, "publickey")

    def test_invalid_user_flag(self):
        events, _ = parse_lines(
            ["Nov 21 10:00:00 host sshd[1]: Failed password for invalid user pi from 198.51.100.2 port 22 ssh2"], 2026)
        self.assertTrue(events[0].invalid_user)
        self.assertEqual(events[0].user, "pi")

    def test_non_ssh_lines_skipped(self):
        events, skipped = parse_lines(["Nov 21 10:00:00 host CRON[5]: (root) CMD (true)"], 2026)
        self.assertEqual(events, [])
        self.assertEqual(skipped, 1)

    def test_new_year_rollover(self):
        events, _ = parse_lines([
            "Dec 31 23:59:50 host sshd[1]: Failed password for root from 203.0.113.1 port 22 ssh2",
            "Jan  1 00:00:05 host sshd[1]: Failed password for root from 203.0.113.1 port 22 ssh2",
        ], 2026)
        self.assertEqual(events[1].time.year, 2027)


class DetectionTests(unittest.TestCase):
    def rules(self, lines, **kw):
        events, _ = parse_lines(lines, 2026)
        return [f.rule for f in analyse(events, **kw)]

    def test_brute_force_detected(self):
        self.assertIn("brute-force", self.rules(fails("203.0.113.9", "root", 0, 6, 2)))

    def test_slow_attempts_not_brute_force(self):
        # 6 failures, 30s apart = 150s total, outside a 60s window
        self.assertNotIn("brute-force", self.rules(fails("203.0.113.9", "root", 0, 6, 30)))

    def test_success_after_failures(self):
        lines = fails("192.0.2.7", "deploy", 0, 6, 2) + [
            "Nov 21 10:00:30 host sshd[1]: Accepted password for deploy from 192.0.2.7 port 22 ssh2"]
        self.assertIn("success-after-failures", self.rules(lines))

    def test_normal_typo_not_flagged(self):
        lines = fails("10.0.0.5", "haitham", 0, 1, 1) + [
            "Nov 21 10:00:10 host sshd[1]: Accepted password for haitham from 10.0.0.5 port 22 ssh2"]
        self.assertEqual(self.rules(lines), [])

    def test_password_spray(self):
        lines = []
        for i, u in enumerate(["a", "b", "c", "d", "e"]):
            lines += fails("198.51.100.3", u, i * 120, 1, 1)
        self.assertEqual(self.rules(lines), ["password-spray"])


if __name__ == "__main__":
    unittest.main()
