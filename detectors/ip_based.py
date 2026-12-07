"""Method 1: threshold on failed attempts per source IP in a sliding window."""
from collections import defaultdict

from detectors.common import merge_windows, severity_by_ratio
from models import Alert, FAILED


def detect_ip_bruteforce(events, threshold=5, window_seconds=60):
    by_ip = defaultdict(list)
    for event in events:
        if event.status == FAILED:
            by_ip[event.ip_address].append(event)

    alerts = []
    for ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda e: e.timestamp)
        times = [e.timestamp for e in ip_events]

        for first, last in merge_windows(times, threshold, window_seconds):
            chunk = ip_events[first:last + 1]
            alerts.append(Alert(
                method="IP-Based",
                severity=severity_by_ratio(len(chunk), threshold),
                start=chunk[0].timestamp,
                end=chunk[-1].timestamp,
                attempts=len(chunk),
                ip_address=ip,
                unique_accounts=len({e.username for e in chunk}),
                source_ips={ip},
            ))

    alerts.sort(key=lambda a: a.start)
    return alerts
