"""Generate SYNTHETIC sample logs for testing the analyzer.

All IPs are from documentation ranges (RFC 5737: 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) or private ranges, so they never point at real systems.
"""
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(7)
OUT = Path(__file__).parent / "sample_logs"
OUT.mkdir(exist_ok=True)
start = datetime(2026, 12, 9, 8, 0, 0)
lines = []


def syslog(ts, msg, pid):
    lines.append((ts, f"{ts:%b %d %H:%M:%S} web-01 sshd[{pid}]: {msg}"))


# Normal employee logins during the day
for i in range(25):
    ts = start + timedelta(minutes=random.randint(0, 600))
    user = random.choice(["alice", "bob", "deploy"])
    syslog(ts, f"Accepted publickey for {user} from 10.0.0.{random.randint(10, 60)} port {random.randint(40000, 60000)} ssh2", 1000 + i)

# A few typos from a legitimate user (should NOT trigger)
for i in range(2):
    syslog(start + timedelta(hours=2, seconds=i * 20), f"Failed password for alice from 10.0.0.23 port 51000 ssh2", 2000 + i)

# Attack 1: brute force on root, ends with a successful login (compromise)
t = start + timedelta(hours=3)
for i in range(60):
    syslog(t + timedelta(seconds=i * 3), "Failed password for root from 203.0.113.45 port %d ssh2" % (40000 + i), 3000 + i)
syslog(t + timedelta(seconds=185), "Accepted password for root from 203.0.113.45 port 40999 ssh2", 3999)

# Attack 2: password spraying / user enumeration
t = start + timedelta(hours=5)
for i, user in enumerate(["admin", "test", "oracle", "postgres", "ubuntu", "git", "guest", "user", "ftp"]):
    syslog(t + timedelta(seconds=i * 11), f"Invalid user {user} from 198.51.100.77 port {50000 + i}", 4000 + i)
    syslog(t + timedelta(seconds=i * 11 + 1), f"Failed password for invalid user {user} from 198.51.100.77 port {50000 + i} ssh2", 4100 + i)

lines.sort()
(OUT / "auth.log").write_text("\n".join(l for _, l in lines) + "\n")

# Windows Security events (as exported with Get-WinEvent | Export-Csv)
rows = []
t = start + timedelta(hours=6)
for i in range(30):
    rows.append({"TimeCreated": (t + timedelta(seconds=i * 4)).isoformat(), "Id": 4625,
                 "TargetUserName": "Administrator", "IpAddress": "192.0.2.10"})
rows.append({"TimeCreated": (t + timedelta(seconds=130)).isoformat(), "Id": 4624,
             "TargetUserName": "Administrator", "IpAddress": "192.0.2.10"})
for i in range(10):
    rows.append({"TimeCreated": (start + timedelta(minutes=30 * i)).isoformat(), "Id": 4624,
                 "TargetUserName": "hasnain", "IpAddress": "10.0.0.15"})
with (OUT / "windows_security.csv").open("w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["TimeCreated", "Id", "TargetUserName", "IpAddress"])
    w.writeheader()
    w.writerows(sorted(rows, key=lambda r: r["TimeCreated"]))
print(f"Wrote {len(lines)} SSH lines and {len(rows)} Windows events to {OUT}")
