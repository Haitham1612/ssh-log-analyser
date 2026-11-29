#!/usr/bin/env python3
"""
ssh-log-analyser

Reads Linux SSH auth logs and flags three things:
  1. Brute force    - lots of failed logins from one IP in a short window
  2. Password spray - one IP trying lots of different usernames
  3. Success after failures - an IP that failed loads, then got in (worst case)

Standard library only, so it runs anywhere Python 3.9+ is installed.
"""

import argparse
import gzip
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta

# --- Line formats -----------------------------------------------------------
# Older syslog style:   "Nov 21 17:24:01 server sshd[1234]: message"
CLASSIC_LINE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
# Newer rsyslog style (Ubuntu 24.04+):
#   "2026-11-21T17:24:01.123456+00:00 server sshd[1234]: message"
ISO_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)

# --- sshd messages we care about -------------------------------------------
FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)


@dataclass
class Event:
    time: datetime
    kind: str          # "failed" or "accepted"
    user: str
    ip: str
    method: str
    invalid_user: bool = False


@dataclass
class Finding:
    severity: str      # HIGH / MEDIUM
    rule: str
    ip: str
    time: str
    detail: str


# --- Parsing ----------------------------------------------------------------
def parse_timestamp(raw, year):
    """Turn either timestamp format into a naive datetime."""
    if raw[0].isdigit():
        ts = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return ts.replace(tzinfo=None)
    # Classic syslog has no year, so we have to supply one
    return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")


def parse_lines(lines, year):
    """Return (events, skipped_line_count)."""
    events = []
    skipped = 0
    last_time = None

    for line in lines:
        line = line.rstrip("\n")
        m = CLASSIC_LINE.match(line) or ISO_LINE.match(line)
        if not m:
            skipped += 1
            continue

        try:
            ts = parse_timestamp(m["ts"], year)
        except ValueError:
            skipped += 1
            continue

        # Classic logs that run over New Year: Dec 31 -> Jan 1 would look
        # like time going backwards, so bump the year.
        if (not m["ts"][0].isdigit() and last_time
                and ts < last_time - timedelta(days=180)):
            year += 1
            ts = ts.replace(year=year)
        last_time = ts

        msg = m["msg"]
        f = FAILED.match(msg)
        a = ACCEPTED.match(msg)
        if f:
            events.append(Event(ts, "failed", f["user"], f["ip"],
                                f["method"], bool(f["invalid"])))
        elif a:
            events.append(Event(ts, "accepted", a["user"], a["ip"], a["method"]))
        else:
            skipped += 1   # other sshd noise (disconnects, session opened etc.)

    return events, skipped


# --- Detection --------------------------------------------------------------
def analyse(events, threshold=5, window=60, spray_users=5):
    findings = []
    fails_by_ip = Counter()
    users_by_ip = defaultdict(set)
    recent = defaultdict(deque)        # ip -> timestamps of recent failures
    brute_flagged = {}                 # ip -> its brute-force Finding
    success_flagged = set()

    for ev in sorted(events, key=lambda e: e.time):
        if ev.kind == "failed":
            fails_by_ip[ev.ip] += 1
            users_by_ip[ev.ip].add(ev.user)

            # Sliding window: drop failures older than `window` seconds
            q = recent[ev.ip]
            q.append(ev.time)
            while (ev.time - q[0]).total_seconds() > window:
                q.popleft()

            if len(q) >= threshold and ev.ip not in brute_flagged:
                brute_flagged[ev.ip] = Finding(
                    "MEDIUM", "brute-force", ev.ip, ev.time.isoformat(), "")
                findings.append(brute_flagged[ev.ip])

        elif ev.kind == "accepted":
            key = (ev.ip, ev.user)
            if fails_by_ip[ev.ip] >= threshold and key not in success_flagged:
                success_flagged.add(key)
                findings.append(Finding(
                    "HIGH", "success-after-failures", ev.ip, ev.time.isoformat(),
                    f"login as '{ev.user}' ({ev.method}) after "
                    f"{fails_by_ip[ev.ip]} failed attempts"))

    # Fill in brute force details now we know the full totals
    for ip, f in brute_flagged.items():
        f.detail = (f"hit {threshold} failed logins within {window}s, "
                    f"{fails_by_ip[ip]} failures in total")

    for ip, users in users_by_ip.items():
        if len(users) >= spray_users:
            findings.append(Finding(
                "MEDIUM", "password-spray", ip, "",
                f"tried {len(users)} different usernames: "
                + ", ".join(sorted(users)[:8])
                + (" ..." if len(users) > 8 else "")))

    order = {"HIGH": 0, "MEDIUM": 1}
    findings.sort(key=lambda f: (order[f.severity], f.ip))
    return findings


LAN_RANGES = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def ip_label(ip):
    """'internal' for your own network ranges, 'external' for everything else."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    return "internal" if any(addr in net for net in LAN_RANGES if net.version == addr.version) else "external"


def summarise(events, top=5):
    failed = [e for e in events if e.kind == "failed"]
    accepted = [e for e in events if e.kind == "accepted"]
    return {
        "failed_logins": len(failed),
        "successful_logins": len(accepted),
        "unique_source_ips": len({e.ip for e in events}),
        "top_failing_ips": Counter(e.ip for e in failed).most_common(top),
        "top_usernames_tried": Counter(e.user for e in failed).most_common(top),
    }


# --- Output -----------------------------------------------------------------
def print_report(summary, findings, skipped):
    print("=== SSH log summary ===")
    print(f"Failed logins:      {summary['failed_logins']}")
    print(f"Successful logins:  {summary['successful_logins']}")
    print(f"Unique source IPs:  {summary['unique_source_ips']}")
    print(f"Lines skipped:      {skipped}")

    print("\nTop failing IPs:")
    for ip, n in summary["top_failing_ips"]:
        print(f"  {ip:<18} {n:>5}  ({ip_label(ip)})")

    print("\nTop usernames tried:")
    for user, n in summary["top_usernames_tried"]:
        print(f"  {user:<18} {n:>5}")

    print(f"\n=== Findings ({len(findings)}) ===")
    if not findings:
        print("  Nothing flagged.")
    for f in findings:
        when = f"  first seen {f.time}" if f.time else ""
        print(f"  [{f.severity}] {f.rule} from {f.ip}{when}")
        print(f"      {f.detail}")


def open_log(path):
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Flag brute force, password spraying and suspicious "
                    "logins in SSH auth logs.")
    p.add_argument("logfile", help="path to auth.log (.gz works too), or - for stdin")
    p.add_argument("-t", "--threshold", type=int, default=5,
                   help="failed logins that count as brute force (default 5)")
    p.add_argument("-w", "--window", type=int, default=60,
                   help="time window in seconds for brute force (default 60)")
    p.add_argument("-s", "--spray-users", type=int, default=5,
                   help="distinct usernames from one IP that count as spraying (default 5)")
    p.add_argument("-y", "--year", type=int, default=datetime.now().year,
                   help="year for classic syslog lines that have no year")
    p.add_argument("--top", type=int, default=5, help="how many top IPs/users to show")
    p.add_argument("--json", metavar="FILE", help="also write the report as JSON")
    args = p.parse_args(argv)

    try:
        with open_log(args.logfile) as fh:
            events, skipped = parse_lines(fh, args.year)
    except FileNotFoundError:
        print(f"error: can't find {args.logfile}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"error: no permission to read {args.logfile} (try sudo)", file=sys.stderr)
        return 1

    findings = analyse(events, args.threshold, args.window, args.spray_users)
    summary = summarise(events, args.top)
    print_report(summary, findings, skipped)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as out:
            json.dump({"summary": summary,
                       "findings": [asdict(f) for f in findings]}, out, indent=2)
        print(f"\nJSON report written to {args.json}")

    # Exit code 2 if anything HIGH was found, handy for scripts and cron jobs
    return 2 if any(f.severity == "HIGH" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
