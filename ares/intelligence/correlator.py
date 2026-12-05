"""Threat intelligence — simple, local correlation of events/logs.

Counts failed SSH logins per IP from an auth log (defensive use
only: analyse logs from systems you administer or with explicit
authorisation). No network access, no external feeds in v0.1.
"""
from __future__ import annotations

import re
from collections import Counter

FAILED = re.compile(
    r"Failed password for (?:invalid user )?\S+ from (\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED = re.compile(
    r"Accepted password for \S+ from (\d+\.\d+\.\d+\.\d+)"
)


def analyse_auth_log_text(text: str, threshold: int = 5) -> dict:
    """Same as :func:`analyse_auth_log`, but over a text string."""
    failures: Counter = Counter()
    accepted: list[str] = []
    for line in text.splitlines():
        m = FAILED.search(line)
        if m:
            failures[m.group(1)] += 1
            continue
        m = ACCEPTED.search(line)
        if m:
            accepted.append(m.group(1))
    suspicious = {ip: n for ip, n in failures.items() if n >= threshold}
    return {
        "total_failures": sum(failures.values()),
        "distinct_ips": len(failures),
        "accepted_logins": len(accepted),
        "suspicious_ips": suspicious,
    }


def analyse_auth_log(path: str, threshold: int = 5) -> dict:
    failures: Counter = Counter()
    accepted: list[str] = []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            m = FAILED.search(line)
            if m:
                failures[m.group(1)] += 1
                continue
            m = ACCEPTED.search(line)
            if m:
                accepted.append(m.group(1))
    suspicious = {ip: n for ip, n in failures.items() if n >= threshold}
    return {
        "total_failures": sum(failures.values()),
        "distinct_ips": len(failures),
        "accepted_logins": len(accepted),
        "suspicious_ips": suspicious,
    }
