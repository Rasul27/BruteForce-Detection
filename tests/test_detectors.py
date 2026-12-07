from datetime import datetime, timedelta
from pathlib import Path

from detectors import detect_account_bruteforce, detect_ip_bruteforce, detect_risk_based
from log_parser import read_log_file
from models import Event, FAILED, SUCCESS

DATA = Path(__file__).parent.parent / "data"
T0 = datetime(2026, 11, 23, 13, 0, 0)


def ev(offset_s, user="admin", ip="192.0.2.1", status=FAILED, base=T0):
    return Event(base + timedelta(seconds=offset_s), user, ip, status)


# ---------- IP-based ----------

def test_ip_burst_is_detected():
    alerts = detect_ip_bruteforce([ev(i) for i in range(6)])
    assert len(alerts) == 1
    assert alerts[0].ip_address == "192.0.2.1"
    assert alerts[0].attempts == 6


def test_typo_user_is_not_flagged():
    events = [ev(0), ev(10), ev(20)]  # three mistyped passwords
    assert detect_ip_bruteforce(events) == []
    assert detect_account_bruteforce(events) == []
    assert detect_risk_based(events) == []


def test_slow_attack_below_window_is_not_detected():
    events = [ev(i * 30) for i in range(5)]  # 1 attempt / 30 s
    assert detect_ip_bruteforce(events, threshold=5, window_seconds=60) == []


def test_one_continuous_attack_gives_one_alert():
    alerts = detect_ip_bruteforce([ev(i) for i in range(120)])
    assert len(alerts) == 1
    assert alerts[0].attempts == 120
    assert alerts[0].severity == "HIGH"


def test_two_separate_attacks_give_two_alerts():
    events = [ev(i) for i in range(6)] + [ev(5 * 3600 + i) for i in range(6)]
    assert len(detect_ip_bruteforce(events)) == 2


def test_successful_logins_are_ignored():
    events = [ev(i, status=SUCCESS) for i in range(10)]
    assert detect_ip_bruteforce(events) == []
    assert detect_account_bruteforce(events) == []
    assert detect_risk_based(events) == []


def test_window_across_new_year():
    base = datetime(2026, 12, 31, 23, 59, 58)
    events = [ev(i, base=base) for i in range(6)]  # crosses midnight
    alerts = detect_ip_bruteforce(events)
    assert len(alerts) == 1
    assert alerts[0].start.year == 2026 and alerts[0].end.year == 2027


# ---------- Distributed attack: the main comparison of the thesis ----------

def test_distributed_attack_only_account_aware_sees_it():
    events = read_log_file(DATA / "sample_auth.log", year=2026)
    assert detect_ip_bruteforce(events) == []

    alerts = detect_account_bruteforce(events)
    assert len(alerts) == 1
    assert alerts[0].username == "admin"
    assert alerts[0].unique_ips == 3
    assert alerts[0].severity == "MEDIUM"  # 6 attempts = LOW, bumped for 3 IPs


# ---------- Risk-based ----------

def test_password_spraying_is_detected():
    events = read_log_file(DATA / "risk_test.log", year=2026)
    alerts = detect_risk_based(events)
    assert len(alerts) == 1
    assert alerts[0].ip_address == "192.0.2.50"
    assert alerts[0].unique_accounts == 6
    assert alerts[0].severity == "HIGH"
    assert alerts[0].risk_score >= 70
    assert alerts[0].reasons


def test_risk_four_failures_one_account_is_not_an_alert():
    events = [ev(i * 20) for i in range(4)]
    assert detect_risk_based(events) == []


def test_risk_two_attacks_two_alerts():
    first = [ev(i, user=f"u{i}") for i in range(6)]
    second = [ev(3 * 3600 + i, user=f"u{i}") for i in range(6)]
    assert len(detect_risk_based(first + second)) == 2


# ---------- Risk-based: account signals, merging, compromise ----------

def test_risk_single_attacker_gives_one_merged_alert():
    alerts = detect_risk_based([ev(i) for i in range(10)])
    assert len(alerts) == 1
    assert alerts[0].ip_address == "192.0.2.1"
    assert alerts[0].username == "admin"


def test_risk_distributed_attack_is_detected_on_the_account():
    events = [ev(i * 2 + j, ip=f"198.51.100.{j}") for j in range(6) for i in range(3)]
    alerts = detect_risk_based(events)
    assert len(alerts) == 1
    assert alerts[0].username == "admin"
    assert alerts[0].ip_address is None
    assert alerts[0].unique_ips == 6
    assert alerts[0].risk_score >= 70
    assert detect_ip_bruteforce(events) == []  # each IP stays below the threshold


def test_risk_success_after_failures_from_same_ip_is_compromise():
    events = [ev(i, user="root") for i in range(8)]
    events.append(ev(9, user="root", status=SUCCESS))
    alerts = detect_risk_based(events)
    assert len(alerts) == 1
    assert alerts[0].compromised
    assert alerts[0].severity == "HIGH"


def test_risk_success_from_another_ip_is_not_compromise():
    events = [ev(i, user="root", ip="203.0.113.9") for i in range(8)]
    events.append(ev(9, user="root", ip="10.0.1.5", status=SUCCESS))  # the real owner
    alerts = detect_risk_based(events)
    assert alerts and not any(a.compromised for a in alerts)


def test_risk_typos_then_success_is_not_an_alert():
    events = [ev(i * 5) for i in range(4)] + [ev(25, status=SUCCESS)]
    assert detect_risk_based(events) == []


def test_alerts_carry_their_source_ips():
    assert detect_ip_bruteforce([ev(i) for i in range(6)])[0].source_ips == {"192.0.2.1"}
    events = [ev(i, ip=f"198.51.100.{i}") for i in range(6)]
    assert detect_account_bruteforce(events)[0].source_ips == {f"198.51.100.{i}" for i in range(6)}
