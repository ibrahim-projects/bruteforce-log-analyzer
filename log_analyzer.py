"""Brute-Force Log Analyzer.

Parses authentication logs and detects:
  * brute force       - many failed logins from one IP in a short window
  * password spraying - one IP trying many different usernames
  * possible compromise - a successful login from an IP right after failures
  * invalid-user probing - attempts against accounts that don't exist

Supported inputs:
  * Linux OpenSSH logs (/var/log/auth.log, /var/log/secure)
  * Windows Security events exported to CSV
    (columns: TimeCreated, Id, TargetUserName, IpAddress; Id 4625 = failure, 4624 = success)
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

SSH_FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
SSH_ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})")
ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")


@dataclass
class AuthEvent:
    ts: datetime
    outcome: str  # failure / success / invalid_user
    user: str
    ip: str
    line: int


@dataclass
class Finding:
    kind: str
    severity: str
    ip: str
    first_seen: str
    last_seen: str
    detail: str
    users: list[str] = field(default_factory=list)
    count: int = 0


def parse_ssh_log(path: Path, year: int) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    with path.open(encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            ts = None
            if m := ISO_TS.match(line):
                ts = datetime.fromisoformat(m["ts"])
            elif m := SYSLOG_TS.match(line):
                ts = datetime.strptime(f"{year} {' '.join(m['ts'].split())}", "%Y %b %d %H:%M:%S")
            if ts is None or "sshd" not in line:
                continue
            if m := SSH_ACCEPTED.search(line):
                events.append(AuthEvent(ts, "success", m["user"], m["ip"], n))
            elif m := SSH_FAILED.search(line):
                events.append(AuthEvent(ts, "failure", m["user"], m["ip"], n))
            elif m := SSH_INVALID.search(line):
                events.append(AuthEvent(ts, "invalid_user", m["user"], m["ip"], n))
    # OpenSSH logs "Invalid user X" and then "Failed password for invalid user X" for the
    # same attempt; keep only one event per attempt so counts aren't doubled.
    failures: dict[tuple[str, str], list[datetime]] = defaultdict(list)
    for e in events:
        if e.outcome == "failure":
            failures[(e.ip, e.user)].append(e.ts)
    return [e for e in events if not (
        e.outcome == "invalid_user"
        and any(timedelta(0) <= t - e.ts <= timedelta(seconds=10) for t in failures.get((e.ip, e.user), [])))]


def parse_windows_csv(path: Path) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as f:
        for n, row in enumerate(csv.DictReader(f), 2):
            try:
                event_id = int(row.get("Id") or row.get("EventID") or 0)
                ts = datetime.fromisoformat(str(row.get("TimeCreated", "")).replace("Z", "").split(".")[0])
            except ValueError:
                continue
            ip = (row.get("IpAddress") or "-").strip()
            user = (row.get("TargetUserName") or "-").strip()
            if event_id == 4625:
                events.append(AuthEvent(ts, "failure", user, ip, n))
            elif event_id == 4624 and ip not in ("-", "", "127.0.0.1", "::1"):
                events.append(AuthEvent(ts, "success", user, ip, n))
    return events


def detect(events: list[AuthEvent], threshold: int = 5, window_minutes: int = 5,
           spray_users: int = 5) -> list[Finding]:
    events = sorted(events, key=lambda e: e.ts)
    window = timedelta(minutes=window_minutes)
    by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in events:
        by_ip[e.ip].append(e)

    findings: list[Finding] = []
    for ip, evs in by_ip.items():
        fails = [e for e in evs if e.outcome in ("failure", "invalid_user")]

        # 1. Brute force: sliding window over failures
        q: deque[AuthEvent] = deque()
        peak = 0
        peak_window: tuple[datetime, datetime] | None = None
        for e in fails:
            q.append(e)
            while q and e.ts - q[0].ts > window:
                q.popleft()
            if len(q) > peak:
                peak, peak_window = len(q), (q[0].ts, e.ts)
        if peak >= threshold and peak_window:
            findings.append(Finding(
                "Brute force", "high" if peak < threshold * 4 else "critical", ip,
                peak_window[0].isoformat(), peak_window[1].isoformat(),
                f"{peak} failed logins within {window_minutes} min ({len(fails)} failures in total)",
                sorted({e.user for e in fails})[:10], len(fails)))

        # 2. Password spraying: many distinct usernames
        users = {e.user for e in fails}
        if len(users) >= spray_users:
            findings.append(Finding(
                "Password spraying / user enumeration", "high", ip,
                fails[0].ts.isoformat(), fails[-1].ts.isoformat(),
                f"Tried {len(users)} different usernames", sorted(users)[:15], len(fails)))

        # 3. Success after failures = possible compromise
        for e in evs:
            if e.outcome != "success":
                continue
            prior = [f for f in fails if timedelta(0) <= e.ts - f.ts <= timedelta(hours=1)]
            if len(prior) >= threshold:
                findings.append(Finding(
                    "Possible account compromise", "critical", ip,
                    prior[0].ts.isoformat(), e.ts.isoformat(),
                    f"Successful login as '{e.user}' after {len(prior)} failures from the same IP (log line {e.line})",
                    [e.user], len(prior) + 1))
    order = {"critical": 0, "high": 1, "medium": 2}
    return sorted(findings, key=lambda f: (order.get(f.severity, 3), -f.count))


def summarize(events: list[AuthEvent]) -> dict:
    fails = [e for e in events if e.outcome != "success"]
    return {
        "total_events": len(events),
        "failed": len(fails),
        "successful": len(events) - len(fails),
        "unique_ips": len({e.ip for e in events}),
        "top_attacking_ips": Counter(e.ip for e in fails).most_common(5),
        "top_targeted_users": Counter(e.user for e in fails).most_common(5),
    }


def plot(events: list[AuthEvent], out: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fails = Counter(e.ts.replace(second=0, minute=e.ts.minute // 10 * 10) for e in events if e.outcome != "success")
    ok = Counter(e.ts.replace(second=0, minute=e.ts.minute // 10 * 10) for e in events if e.outcome == "success")
    keys = sorted(set(fails) | set(ok))
    fig, ax = plt.subplots(figsize=(11, 4), facecolor="#0b1220")
    ax.set_facecolor("#0b1220")
    ax.bar(keys, [fails[k] for k in keys], width=0.006, color="#f87171", label="Failed")
    ax.bar(keys, [ok[k] for k in keys], width=0.006, color="#2dd4bf", label="Successful", bottom=[fails[k] for k in keys])
    ax.set_title("Login attempts per 10 minutes", color="#e2e8f0")
    ax.tick_params(colors="#94a3b8")
    for s in ax.spines.values():
        s.set_color("#1e293b")
    ax.legend(facecolor="#111a2e", labelcolor="#e2e8f0")
    fig.autofmt_xdate()
    fig.tight_layout()
    fig.savefig(out, dpi=120)
    plt.close(fig)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Detect brute force and suspicious logins in auth logs")
    ap.add_argument("logfile", type=Path)
    ap.add_argument("--format", choices=["auto", "ssh", "windows-csv"], default="auto")
    ap.add_argument("--threshold", type=int, default=5, help="Failures in the window to flag brute force")
    ap.add_argument("--window", type=int, default=5, help="Window size in minutes")
    ap.add_argument("--year", type=int, default=datetime.now().year, help="Year for syslog timestamps (they have none)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--chart", type=Path, help="Save a PNG chart of login attempts")
    args = ap.parse_args(argv)

    if not args.logfile.exists():
        print(f"File not found: {args.logfile}", file=sys.stderr)
        return 2
    fmt = args.format
    if fmt == "auto":
        fmt = "windows-csv" if args.logfile.suffix.lower() == ".csv" else "ssh"
    events = parse_windows_csv(args.logfile) if fmt == "windows-csv" else parse_ssh_log(args.logfile, args.year)
    findings = detect(events, args.threshold, args.window)
    summary = summarize(events)

    if args.json:
        print(json.dumps({"summary": summary, "findings": [asdict(f) for f in findings]}, indent=2, default=str))
    else:
        print(f"Analyzed {summary['total_events']} auth events: {summary['failed']} failed, "
              f"{summary['successful']} successful, {summary['unique_ips']} unique IPs\n")
        if not findings:
            print("No suspicious activity found.")
        for f in findings:
            print(f"[{f.severity.upper():8}] {f.kind} from {f.ip}")
            print(f"           {f.detail}")
            print(f"           {f.first_seen} -> {f.last_seen}")
            if f.users:
                print(f"           users: {', '.join(f.users)}")
            print()
        print("Top attacking IPs:  " + ", ".join(f"{ip} ({n})" for ip, n in summary["top_attacking_ips"]))
        print("Top targeted users: " + ", ".join(f"{u} ({n})" for u, n in summary["top_targeted_users"]))
    if args.chart:
        plot(events, args.chart)
        print(f"\nChart saved to {args.chart}", file=sys.stderr)
    return 1 if any(f.severity == "critical" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
