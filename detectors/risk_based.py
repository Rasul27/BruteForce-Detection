"""Method 3 (proposed): risk score built from several indicators.

The score is computed for two kinds of entity and the results are merged:

  * per SOURCE IP    -> volume of failures, number of different accounts
                        targeted (spraying), speed of failures
  * per ACCOUNT      -> volume of failures from ANY IP, number of different
                        IPs attacking it (distributed attack), speed of
                        failures, and a successful login after many failures

Points (starting values, configurable experimental parameters):
  volume          10 per failed attempt in the window, max 40
  spread          +25 if 3 or more different accounts (IP entity) or
                  3 or more different IPs (account entity)
  speed           +25 if 5 or more failures within 60 seconds
  heavy volume    +10 if 8 or more failures in the window
  compromise      +30 if a successful login follows 5 or more failures on the
                  same account inside the window AND the IP that logs in made
                  3 or more of those failures itself (account entity only)

An alert is raised when the score reaches `min_score` (default 50), so volume
alone (max 40) never triggers: a user who mistypes a password a few times is
not flagged. Severity: HIGH from 70 points or on compromise, MEDIUM from 40.

The score is a prioritisation aid, not proof of malicious intent.
Everything is O(n) per entity (two pointers), so large logs are fine.
"""
from collections import Counter, defaultdict
from datetime import timedelta

from models import Alert, FAILED, SUCCESS

SPREAD_MIN = 3
FAST_MIN = 5
HEAVY_MIN = 8
COMPROMISE_MIN_FAILURES = 5
COMPROMISE_MIN_OWN_FAILURES = 3  # failures made by the IP that finally logs in
COMPROMISE_POINTS = 30


def _score(count, spread, fast_count, kind, window_minutes):
    score = min(count * 10, 40)
    if kind == "ip":
        reasons = [f"{count} failed attempts from one IP in {window_minutes} min"]
    else:
        reasons = [f"{count} failed attempts on one account in {window_minutes} min"]

    if spread >= SPREAD_MIN:
        score += 25
        if kind == "ip":
            reasons.append(f"{spread} different accounts targeted from this IP")
        else:
            reasons.append(f"{spread} different IPs attacking this account")
    if fast_count >= FAST_MIN:
        score += 25
        reasons.append(f"{fast_count} attempts within 60 seconds")
    if count >= HEAVY_MIN:
        score += 10
        reasons.append(f"{HEAVY_MIN} or more attempts within the window")
    return score, reasons


def _severity(score, compromised=False):
    if compromised or score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def _scan_entities(events, kind, window, fast_window, min_score):
    """Return incidents (dicts) for every IP (kind='ip') or account."""
    if kind == "ip":
        key = lambda e: e.ip_address
        other = lambda e: e.username
    else:
        key = lambda e: e.username
        other = lambda e: e.ip_address

    groups = defaultdict(list)
    for event in events:
        if event.status == FAILED or (kind == "account" and event.status == SUCCESS):
            groups[key(event)].append(event)

    window_minutes = int(window.total_seconds() // 60)
    incidents = []

    for name, evs in groups.items():
        evs.sort(key=lambda e: e.timestamp)
        fails = []
        spread_counter = Counter()
        left = fast_left = 0
        current = None

        for ev in evs:
            now = ev.timestamp
            if ev.status == FAILED:
                fails.append(ev)
                spread_counter[other(ev)] += 1

            while left < len(fails) and now - fails[left].timestamp > window:
                gone = other(fails[left])
                spread_counter[gone] -= 1
                if spread_counter[gone] == 0:
                    del spread_counter[gone]
                left += 1
            fast_left = max(fast_left, left)
            while fast_left < len(fails) and now - fails[fast_left].timestamp > fast_window:
                fast_left += 1

            count = len(fails) - left
            if count == 0:
                if current is not None:
                    incidents.append(current)
                    current = None
                continue

            score, reasons = _score(count, len(spread_counter),
                                    len(fails) - fast_left, kind, window_minutes)
            compromised = False
            if ev.status == SUCCESS:
                # compromise = success from an IP that itself failed several times
                # on this account; a legitimate user logging in from elsewhere
                # (or after one or two typos) is not
                if (count >= COMPROMISE_MIN_FAILURES
                        and spread_counter[ev.ip_address] >= COMPROMISE_MIN_OWN_FAILURES):
                    score += COMPROMISE_POINTS
                    reasons.append(f"successful login after {count} failures")
                    compromised = True
                else:
                    continue  # an ordinary successful login, nothing to report
            score = min(score, 100)

            if score >= min_score:
                if current is None:
                    current = {"kind": kind, "name": name, "start": fails[left].timestamp,
                               "end": now, "score": score, "reasons": reasons,
                               "attempts": count, "others": set(spread_counter),
                               "compromised": compromised}
                else:
                    current["end"] = now
                    current["attempts"] = max(current["attempts"], count)
                    current["others"] |= set(spread_counter)
                    current["compromised"] = current["compromised"] or compromised
                    if score >= current["score"]:
                        current["score"] = score
                        current["reasons"] = reasons
            elif current is not None and ev.status == FAILED:
                incidents.append(current)
                current = None

        if current is not None:
            incidents.append(current)

    return incidents


def _overlap(a, b):
    return a["start"] <= b["end"] and b["start"] <= a["end"]


def detect_risk_based(events, window_seconds=600, fast_window_seconds=60, min_score=50):
    window = timedelta(seconds=window_seconds)
    fast_window = timedelta(seconds=fast_window_seconds)

    ip_incidents = _scan_entities(events, "ip", window, fast_window, min_score)
    acc_incidents = _scan_entities(events, "account", window, fast_window, min_score)

    alerts, used = [], set()

    # one attacker hitting one account gives an IP incident AND an account
    # incident: report them as ONE alert
    for ip_inc in ip_incidents:
        partner = None
        for i, acc_inc in enumerate(acc_incidents):
            if (i not in used and _overlap(ip_inc, acc_inc)
                    and acc_inc["name"] in ip_inc["others"]
                    and ip_inc["name"] in acc_inc["others"]):
                partner = i
                break

        if partner is None:
            alerts.append(Alert(
                method="Risk-Based", severity=_severity(ip_inc["score"], ip_inc["compromised"]),
                start=ip_inc["start"], end=ip_inc["end"], attempts=ip_inc["attempts"],
                ip_address=ip_inc["name"], unique_accounts=len(ip_inc["others"]),
                risk_score=ip_inc["score"], reasons=ip_inc["reasons"],
                compromised=ip_inc["compromised"], source_ips={ip_inc["name"]}))
            continue

        used.add(partner)
        acc_inc = acc_incidents[partner]
        score = max(ip_inc["score"], acc_inc["score"])
        compromised = ip_inc["compromised"] or acc_inc["compromised"]
        reasons = list(dict.fromkeys(ip_inc["reasons"] + acc_inc["reasons"]))
        alerts.append(Alert(
            method="Risk-Based", severity=_severity(score, compromised),
            start=min(ip_inc["start"], acc_inc["start"]), end=max(ip_inc["end"], acc_inc["end"]),
            attempts=max(ip_inc["attempts"], acc_inc["attempts"]),
            ip_address=ip_inc["name"], username=acc_inc["name"],
            unique_accounts=len(ip_inc["others"]), unique_ips=len(acc_inc["others"]),
            risk_score=score, reasons=reasons, compromised=compromised,
            source_ips={ip_inc["name"]} | set(acc_inc["others"])))

    for i, acc_inc in enumerate(acc_incidents):
        if i in used:
            continue
        alerts.append(Alert(
            method="Risk-Based", severity=_severity(acc_inc["score"], acc_inc["compromised"]),
            start=acc_inc["start"], end=acc_inc["end"], attempts=acc_inc["attempts"],
            username=acc_inc["name"], unique_ips=len(acc_inc["others"]),
            risk_score=acc_inc["score"], reasons=acc_inc["reasons"],
            compromised=acc_inc["compromised"], source_ips=set(acc_inc["others"])))

    alerts.sort(key=lambda a: a.start)
    return alerts
