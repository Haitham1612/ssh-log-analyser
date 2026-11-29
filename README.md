# ssh-log-analyser

A Python command line tool that reads Linux SSH auth logs and flags signs of attack. It's the kind of check a SOC analyst does by hand with `grep`, turned into something repeatable.

It looks for three things:

- `brute-force` (MEDIUM): one IP hits the failure threshold (default 5) inside a short window (default 60s)
- `password-spray` (MEDIUM): one IP tries lots of different usernames (default 5 or more), often slowly to stay under rate limits
- `success-after-failures` (HIGH): an IP failed at least the threshold number of times and then logged in. I'd look at this one first, because it could mean someone guessed a password

It only uses the Python standard library, so there's nothing to install.

## Usage

```bash
python3 ssh_log_analyser.py samples/sample_auth.log
```

On a real Linux box (Debian/Ubuntu keep SSH logs in `/var/log/auth.log`, RHEL/Fedora use `/var/log/secure`):

```bash
sudo python3 ssh_log_analyser.py /var/log/auth.log
sudo python3 ssh_log_analyser.py /var/log/auth.log.2.gz      # rotated logs work too
journalctl -u ssh --no-pager -o short | python3 ssh_log_analyser.py -
```

Options:

```
-t, --threshold N     failed logins that count as brute force (default 5)
-w, --window SECS     time window for brute force (default 60)
-s, --spray-users N   distinct usernames from one IP that count as spraying (default 5)
-y, --year YYYY       year to use for old-style syslog lines, which don't include one
--top N               how many top IPs and usernames to list (default 5)
--json FILE           also save the report as JSON
```

The exit code is `2` if anything HIGH was found and `0` otherwise, so it can be dropped into a cron job or another script.

## Example output

Run against the included sample log:

```
=== SSH log summary ===
Failed logins:      28
Successful logins:  3
Unique source IPs:  4
Lines skipped:      11

Top failing IPs:
  203.0.113.45          12  (external)
  192.0.2.77             8  (external)
  198.51.100.23          7  (external)
  10.0.0.5               1  (internal)

=== Findings (4) ===
  [HIGH] success-after-failures from 192.0.2.77  first seen 2026-11-20T15:00:40
      login as 'deploy' (password) after 8 failed attempts
  [MEDIUM] brute-force from 192.0.2.77  first seen 2026-11-20T15:00:16
      hit 5 failed logins within 60s, 8 failures in total
  [MEDIUM] password-spray from 198.51.100.23
      tried 7 different usernames: admin, git, oracle, pi, postgres, test, ubuntu
  [MEDIUM] brute-force from 203.0.113.45  first seen 2026-11-20T12:00:10
      hit 5 failed logins within 60s, 12 failures in total
```

The sample log contains three made up attacks plus some normal activity. One normal event is a user mistyping their password once and then logging in, and the tool correctly ignores it.

## How it works

1. Each line is matched against two timestamp formats: classic syslog (`Nov 21 17:24:01`) and the ISO format newer Ubuntu releases use (`2026-11-21T17:24:01.123456+00:00`).
2. Only `sshd` lines are kept, and of those only `Failed ...` and `Accepted ...` messages become events. Everything else is counted as skipped.
3. Brute force detection uses a sliding window per IP: a queue of recent failure times, where anything older than the window gets dropped. If the queue reaches the threshold, the IP is flagged.
4. Spraying is checked at the end by counting distinct usernames per IP.
5. Every successful login is checked against how many times that IP had already failed.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

There are 10 tests covering both log formats, invalid user lines, skipping non-SSH lines, a log that runs over New Year, and each detection rule, including making sure slow attempts and a single typo don't get flagged.

## Limitations

- Thresholds are fixed numbers. A very slow brute force (say one attempt every 10 minutes) won't trigger `brute-force`, although it may still show up as spraying if it cycles through usernames.
- An attacker using many IPs (a botnet) to try one account is spread across IPs, so no single IP may cross the threshold. A per-username rule would catch more of this.
- It only reads logs after the fact and doesn't block anything. Tools like fail2ban do the blocking.
- Classic syslog lines have no year, so the year has to be assumed. The tool handles a log rolling from December into January, but a log that spans more than a year will get confused.
- The internal/external label only knows the standard private ranges (10/8, 172.16/12, 192.168/16, loopback, link-local).

## Ideas for next steps

- Per-username detection to catch distributed attacks
- GeoIP lookup for external IPs
- A `--follow` mode that watches the log live like `tail -f`
- Output in a format a SIEM can ingest

All IPs in the sample log come from the reserved documentation ranges (RFC 5737), so none of them belong to anyone real.
