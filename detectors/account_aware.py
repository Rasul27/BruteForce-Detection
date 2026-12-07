"""Method 2: threshold on failed attempts per target account, from any IP.

Catches distributed attacks where every single IP stays below the
IP-based threshold but the account is hit from many addresses.
"""
from collections import defaultdict

from detectors.common import bump, merge_windows, severity_by_ratio
from models import Alert, FAILED


def detect_account_bruteforce(events, threshold=5, window_seconds=60):
    by_user = defaultdict(list)
    for event in events:
        if event.status == FAILED:
            by_user[event.username].append(event)

    alerts = []
    for username, user_events in by_user.items():
        user_events.sort(key=lambda e: e.timestamp)
        times = [e.timestamp for e in user_events]

        for first, last in merge_windows(times, threshold, window_seconds):
            chunk = user_events[first:last + 1]
            unique_ips = len({e.ip_address for e in chunk})

            severity = severity_by_ratio(len(chunk), threshold)
            if unique_ips >= 3:  # several sources on one account: distributed
                severity = bump(severity)

            alerts.append(Alert(
                method="Account-Aware",
                severity=severity,
                start=chunk[0].timestamp,
                end=chunk[-1].timestamp,
                attempts=len(chunk),
                username=username,
                unique_ips=unique_ips,
                source_ips={e.ip_address for e in chunk},
            ))

    alerts.sort(key=lambda a: a.start)
    return alerts
