"""Command line entry point: python main.py [log_file] [--year 2026]"""
import argparse
from pathlib import Path

from detectors import detect_account_bruteforce, detect_ip_bruteforce, detect_risk_based
from log_parser import read_log_file
from models import FAILED, SUCCESS


def print_alerts(title, alerts, empty_text):
    print(f"\n=== {title} ===")
    if not alerts:
        print(empty_text)
        return

    for a in alerts:
        target = f"IP: {a.ip_address}" if a.ip_address else f"User: {a.username}"
        if a.ip_address and a.username:
            target += f" -> User: {a.username}"
        line = (f"ALERT | {target} | Attempts: {a.attempts} | "
                f"{a.start:%Y-%m-%d %H:%M:%S} - {a.end:%H:%M:%S} | Severity: {a.severity}")
        if a.username and a.unique_ips:
            line += f" | Unique IPs: {a.unique_ips}"
        if a.risk_score is not None:
            line += f" | Risk: {a.risk_score}/100"
        if a.compromised:
            line += " | COMPROMISED: successful login after failures"
        print(line)
        for reason in a.reasons:
            print(f"   - {reason}")


def main():
    parser = argparse.ArgumentParser(description="SSH brute-force detection")
    parser.add_argument("log_file", nargs="?",
                        default=Path(__file__).parent / "data" / "sample_auth.log")
    parser.add_argument("--year", type=int, default=None,
                        help="year of the log (syslog lines have none)")
    args = parser.parse_args()

    events = read_log_file(args.log_file, year=args.year)
    failed = sum(1 for e in events if e.status == FAILED)
    success = sum(1 for e in events if e.status == SUCCESS)

    print("=== SSH LOG ANALYSIS ===")
    print(f"Failed logins: {failed} | Successful logins: {success}")

    print_alerts("METHOD 1: IP-BASED", detect_ip_bruteforce(events),
                 "No IP-based attacks detected.")
    print_alerts("METHOD 2: ACCOUNT-AWARE", detect_account_bruteforce(events),
                 "No account-based attacks detected.")
    print_alerts("METHOD 3: RISK-BASED", detect_risk_based(events),
                 "No risk-based alerts detected.")
    print("\n=== ANALYSIS COMPLETED ===")


if __name__ == "__main__":
    main()
