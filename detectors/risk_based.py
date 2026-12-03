"""Method 3: risk score per source IP built from several signals.

Signals (weights are the starting point for tuning in the experiments):
  * volume:        10 points per failed attempt in the window, max 40
  * spraying:      +25 if 3 or more different accounts were targeted
  * speed:         +25 if 5 or more attempts happened within 60 seconds
  * heavy volume:  +10 if 8 or more attempts in the window

An alert is raised when the score reaches `min_score`. With the default of 50,
volume alone (max 40) is never enough: a user who mistypes a password three or
four times does not trigger an alert.

Everything is O(n) per IP (two pointers), so it works on large logs.
"""
from collections import Counter, defaultdict
from datetime import timedelta

from models import Alert, FAILED


def _score(count, unique_accounts, fast_count, window_minutes):
    score = min(count * 10, 40)
    reasons = [f"{count} failed attempts in {window_minutes} minutes"]

    if unique_accounts >= 3:
        score += 25
        reasons.append(f"{unique_accounts} different accounts targeted")
    if fast_count >= 5:
        score += 25
        reasons.append(f"{fast_count} attempts within 60 seconds")
    if count >= 8:
        score += 10
        reasons.append("8 or more attempts within the window")

    return min(score, 100), reasons


def _severity(score):
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def detect_risk_based(events, window_seconds=600, fast_window_seconds=60, min_score=50):
    window = timedelta(seconds=window_seconds)
    fast_window = timedelta(seconds=fast_window_seconds)

    by_ip = defaultdict(list)
    for event in events:
        if event.status == FAILED:
            by_ip[event.ip_address].append(event)

    alerts = []

    for ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda e: e.timestamp)

        names = Counter()
        left = fast_left = 0
        incident = None

        def close(inc):
            alerts.append(Alert(
                method="Risk-Based",
                severity=_severity(inc["score"]),
                start=inc["start"],
                end=inc["end"],
                attempts=inc["attempts"],
                ip_address=ip,
                unique_accounts=inc["accounts"],
                risk_score=inc["score"],
                reasons=inc["reasons"],
            ))

        for right, event in enumerate(ip_events):
            now = event.timestamp
            names[event.username] += 1

            while now - ip_events[left].timestamp > window:
                gone = ip_events[left].username
                names[gone] -= 1
                if names[gone] == 0:
                    del names[gone]
                left += 1

            while now - ip_events[fast_left].timestamp > fast_window:
                fast_left += 1

            count = right - left + 1
            score, reasons = _score(
                count, len(names), right - fast_left + 1, window_seconds // 60
            )

            if score >= min_score:
                if incident is None:
                    incident = {
                        "start": ip_events[left].timestamp, "end": now,
                        "score": score, "reasons": reasons,
                        "attempts": count, "accounts": len(names),
                    }
                else:
                    incident["end"] = now
                    incident["attempts"] = max(incident["attempts"], count)
                    incident["accounts"] = max(incident["accounts"], len(names))
                    if score >= incident["score"]:
                        incident["score"] = score
                        incident["reasons"] = reasons
            elif incident is not None:
                close(incident)
                incident = None

        if incident is not None:
            close(incident)

    alerts.sort(key=lambda a: a.start)
    return alerts
