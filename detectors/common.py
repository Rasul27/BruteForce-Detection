"""Helpers shared by the detectors."""
from datetime import timedelta

SEVERITIES = ["LOW", "MEDIUM", "HIGH"]


def merge_windows(times, threshold, window_seconds):
    """Find incidents in a sorted list of datetimes.

    A window is any set of events spanning at most `window_seconds` that holds
    at least `threshold` events. Overlapping windows are merged, so one
    continuous attack gives ONE incident and two attacks separated by a quiet
    period give TWO. Returns a list of (first_index, last_index) pairs.
    """
    window = timedelta(seconds=window_seconds)
    incidents = []
    left = 0

    for right in range(len(times)):
        while times[right] - times[left] > window:
            left += 1

        if right - left + 1 >= threshold:
            if incidents and left <= incidents[-1][1]:
                incidents[-1] = (incidents[-1][0], right)
            else:
                incidents.append((left, right))

    return incidents


def severity_by_ratio(attempts, threshold):
    """LOW below 2x threshold, MEDIUM below 4x, HIGH from 4x."""
    ratio = attempts / threshold
    if ratio >= 4:
        return "HIGH"
    if ratio >= 2:
        return "MEDIUM"
    return "LOW"


def bump(severity):
    """Raise severity by one level (HIGH stays HIGH)."""
    return SEVERITIES[min(SEVERITIES.index(severity) + 1, len(SEVERITIES) - 1)]
