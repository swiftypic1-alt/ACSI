from __future__ import annotations

import re
import subprocess
from collections import Counter
from pathlib import Path

FAILED_PATTERNS = (
    re.compile(r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)", re.I),
    re.compile(r"authentication failure.*rhost=([\d.]+).*user=(\S+)", re.I),
    re.compile(r"authentication failure.*\buser=(\S+)", re.I),
)


def read_log_files(paths: tuple[str, ...], max_lines: int = 5000) -> list[str]:
    lines = []
    for raw_path in paths:
        path = Path(raw_path)
        if not path.exists():
            continue
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    lines.append(line.rstrip())
                    if len(lines) >= max_lines:
                        return lines
        except PermissionError:
            continue
    return lines


def read_journal(max_lines: int = 5000) -> list[str]:
    try:
        result = subprocess.run(
            ["journalctl", "--no-pager", "-n", str(max_lines)],
            capture_output=True, text=True, timeout=10, check=False,
        )
        return result.stdout.splitlines()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []


def analyse_logs(max_lines: int = 5000) -> dict:
    auth_lines = read_log_files(("/var/log/auth.log", "/var/log/secure"), max_lines)
    if not auth_lines:
        auth_lines = read_journal(max_lines)

    failures = []
    failed_users = Counter()
    failed_sources = Counter()
    suspicious = []

    for line in auth_lines:
        matched = None
        for pattern in FAILED_PATTERNS:
            matched = pattern.search(line)
            if matched:
                break
        if matched:
            groups = matched.groups()
            if len(groups) == 2:
                if "authentication failure" in line.lower():
                    source, user = groups
                else:
                    user, source = groups
            elif len(groups) == 1:
                user = groups[0]
                source = "local"
            else:
                continue
            failures.append({"user": user, "source": source, "event": line[-180:]})
            failed_users[user] += 1
            failed_sources[source] += 1

        lower = line.lower()
        if any(term in lower for term in ("segfault", "oom-killer", "out of memory", "illegal user")):
            suspicious.append(line[-180:])

    system_lines = read_log_files(("/var/log/syslog", "/var/log/messages"), max_lines)
    service_errors = [
        line[-180:] for line in system_lines
        if any(term in line.lower() for term in ("error", "failed", "failure", "critical", "panic"))
    ][-20:]

    return {
        "auth_events_scanned": len(auth_lines),
        "failed_logins": len(failures),
        "failed_login_events": failures[-20:],
        "failed_users": dict(failed_users.most_common(10)),
        "failed_sources": dict(failed_sources.most_common(10)),
        "service_errors": service_errors,
        "suspicious_events": suspicious[-20:],
    }
