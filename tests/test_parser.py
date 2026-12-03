from datetime import datetime

from log_parser import parse_log_line, read_log_file
from models import FAILED, SUCCESS


def test_failed_password():
    line = "Nov 23 13:00:01 ubuntu sshd[2001]: Failed password for admin from 192.0.2.10 port 22 ssh2"
    e = parse_log_line(line, 2026)
    assert e.status == FAILED
    assert e.username == "admin"
    assert e.ip_address == "192.0.2.10"
    assert e.timestamp == datetime(2026, 11, 23, 13, 0, 1)


def test_failed_password_invalid_user():
    line = "Nov  3 09:00:01 host sshd[1]: Failed password for invalid user oracle from 203.0.113.5 port 5000 ssh2"
    e = parse_log_line(line, 2026)
    assert e.username == "oracle"
    assert e.ip_address == "203.0.113.5"
    assert e.timestamp.day == 3  # single-digit day with double space


def test_accepted_password_and_publickey():
    for method in ("password", "publickey"):
        line = f"Nov 23 13:05:00 host sshd[9]: Accepted {method} for root from 198.51.100.7 port 22 ssh2"
        assert parse_log_line(line, 2026).status == SUCCESS


def test_irrelevant_lines_are_skipped():
    assert parse_log_line("Nov 23 13:00:01 host CRON[1]: session opened", 2026) is None
    assert parse_log_line("garbage", 2026) is None
    # duplicate of "Failed password", must not be counted twice
    assert parse_log_line("Nov 23 13:00:01 host sshd[1]: Invalid user bob from 1.2.3.4 port 1", 2026) is None


def test_crlf_line_endings(tmp_path):
    f = tmp_path / "a.log"
    f.write_bytes(b"Nov 23 13:00:01 h sshd[1]: Failed password for a from 1.1.1.1 port 22 ssh2\r\n")
    events = read_log_file(f, year=2026)
    assert len(events) == 1 and events[0].ip_address == "1.1.1.1"


def test_year_rollover(tmp_path):
    f = tmp_path / "a.log"
    f.write_text(
        "Dec 31 23:59:58 h sshd[1]: Failed password for a from 1.1.1.1 port 22 ssh2\n"
        "Jan  1 00:00:02 h sshd[1]: Failed password for a from 1.1.1.1 port 22 ssh2\n"
    )
    events = read_log_file(f, year=2026)
    assert events[0].timestamp == datetime(2026, 12, 31, 23, 59, 58)
    assert events[1].timestamp == datetime(2027, 1, 1, 0, 0, 2)
