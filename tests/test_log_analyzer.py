from datetime import datetime, timedelta

import log_analyzer as la

T0 = datetime(2026, 1, 1, 12, 0, 0)


def ev(sec, outcome, user="root", ip="203.0.113.5"):
    return la.AuthEvent(T0 + timedelta(seconds=sec), outcome, user, ip, 1)


def test_parses_openssh_lines(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec  9 10:00:01 h sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2\n"
        "Dec  9 10:00:02 h sshd[1]: Failed password for invalid user bob from 203.0.113.5 port 1 ssh2\n"
        "Dec  9 10:00:03 h sshd[1]: Invalid user eve from 203.0.113.6 port 2\n"
        "Dec  9 10:00:09 h sshd[1]: Accepted publickey for alice from 10.0.0.2 port 3 ssh2\n"
        "Dec  9 10:00:10 h CRON[2]: something unrelated\n")
    events = la.parse_ssh_log(log, 2026)
    assert [(e.outcome, e.user, e.ip) for e in events] == [
        ("failure", "root", "203.0.113.5"), ("failure", "bob", "203.0.113.5"),
        ("invalid_user", "eve", "203.0.113.6"), ("success", "alice", "10.0.0.2")]


def test_brute_force_and_compromise_detected():
    events = [ev(i * 5, "failure") for i in range(20)] + [ev(120, "success")]
    kinds = {f.kind for f in la.detect(events)}
    assert "Brute force" in kinds
    assert "Possible account compromise" in kinds


def test_slow_failures_below_threshold_not_flagged():
    events = [ev(i * 600, "failure") for i in range(4)]  # 4 failures, 10 min apart
    assert la.detect(events) == []


def test_password_spraying_detected():
    events = [ev(i * 60, "invalid_user", user=f"u{i}") for i in range(6)]
    assert any(f.kind.startswith("Password spraying") for f in la.detect(events, threshold=50))


def test_sample_logs_end_to_end(tmp_path):
    import subprocess, sys, pathlib
    root = pathlib.Path(__file__).resolve().parent.parent
    subprocess.run([sys.executable, str(root / "generate_sample_logs.py")], check=True, capture_output=True)
    findings = la.detect(la.parse_ssh_log(root / "sample_logs" / "auth.log", 2026))
    ips = {(f.kind, f.ip) for f in findings}
    assert ("Possible account compromise", "203.0.113.45") in ips
    assert ("Password spraying / user enumeration", "198.51.100.77") in ips
    assert not any(f.ip.startswith("10.") for f in findings)  # legit typos not flagged
    win = la.detect(la.parse_windows_csv(root / "sample_logs" / "windows_security.csv"))
    assert any(f.kind == "Possible account compromise" and f.ip == "192.0.2.10" for f in win)
