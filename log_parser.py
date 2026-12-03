"""Parsing of OpenSSH auth.log lines into Event objects.

Syslog timestamps have no year ("Dec  3 10:15:01"), so the year is a parameter.
When it is not given, the current year is used, and a December -> January
rollover inside one file is handled automatically.

Only lines that carry a clear verdict are parsed ("Failed password" and
"Accepted password/publickey"). Lines such as "Invalid user ..." and
"Connection closed by authenticating user ..." are skipped on purpose: sshd
writes them in addition to "Failed password", so counting them would double
every attempt.
"""
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from models import Event, FAILED, SUCCESS

_TIMESTAMP = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s"
)
_FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)
_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)"
)


def parse_log_line(line: str, year: int) -> Optional[Event]:
    """Return an Event for a relevant line, otherwise None."""
    ts_match = _TIMESTAMP.match(line)
    if not ts_match:
        return None

    if m := _FAILED.search(line):
        status = FAILED
    elif m := _ACCEPTED.search(line):
        status = SUCCESS
    else:
        return None

    try:
        timestamp = datetime.strptime(
            f"{year} {ts_match['mon']} {ts_match['day']} {ts_match['time']}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:  # e.g. Feb 29 in a non-leap year
        return None

    return Event(
        timestamp=timestamp,
        username=m["user"],
        ip_address=m["ip"],
        status=status,
    )


def read_log_file(file_path, year: Optional[int] = None) -> list:
    """Read a whole log file and return the list of parsed events."""
    year_given = year is not None
    if not year_given:
        year = datetime.now().year

    events = []
    previous = None

    with open(file_path, "r", encoding="utf-8", errors="replace") as file:
        for line in file:
            event = parse_log_line(line, year)
            if event is None:
                continue

            # Year inferred, but the first event lies in the future:
            # the log is from the previous year (read in January).
            if (
                previous is None
                and not year_given
                and event.timestamp > datetime.now() + timedelta(days=1)
            ):
                year -= 1
                event = parse_log_line(line, year)

            # Time jumped far backwards: December -> January rollover.
            elif previous is not None and event.timestamp < previous - timedelta(days=180):
                year += 1
                event = parse_log_line(line, year)

            events.append(event)
            previous = event.timestamp

    return events
