"""Generator of synthetic SSH auth logs WITH ground-truth labels.

Why it exists: to compute Precision / Recall / FPR we must know which log
lines belong to real attacks. The generator mixes normal activity (including
"hard" cases that look suspicious but are not) with five kinds of attacks:

  brute_force        one IP hammers one account quickly
  brute_force_success  the same, and the attacker finally logs in
  password_spraying  one IP tries many accounts, a few attempts each
  distributed        one account is attacked from many IPs, few attempts per IP
  slow_low           one IP, one account, one attempt every 1.5-3 minutes

The data is synthetic: the proportions below are ASSUMPTIONS and must be
checked later on real logs (honeypot / VPS).

Usage:  python generate_dataset.py --seed 1 --days 3
"""
import argparse
import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

STAFF = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
SERVICE = ["admin", "root", "ubuntu", "deploy", "student", "manager", "support", "backup"]
VALID_USERS = STAFF + SERVICE

COMMON_NAMES = [
    "root", "admin", "user", "test", "guest", "oracle", "postgres", "ftp", "pi",
    "ubuntu", "git", "mysql", "www", "nginx", "jenkins", "tomcat", "ansible",
    "hadoop", "nagios", "elastic", "vagrant", "deploy", "support", "student",
    "manager", "dev", "ftpuser", "backup", "demo", "operator", "info", "sales",
]

ATTACK_KINDS = ["brute_force", "brute_force_success", "password_spraying",
                "distributed", "slow_low"]
NAT_IP = "10.0.0.5"          # shared office address
SCRIPT_IP = "10.0.2.50"      # server with a misconfigured script


@dataclass
class Attack:
    id: int
    kind: str
    start: datetime
    end: datetime
    ips: set = field(default_factory=set)
    usernames: set = field(default_factory=set)


@dataclass
class Episode:
    """One benign login episode (0..N typos, then usually a success)."""
    kind: str
    start: datetime
    end: datetime
    ip: str
    username: str


class _Builder:
    def __init__(self, rng):
        self.rng = rng
        self.rows = []  # (timestamp, text)

    def failed(self, ts, user, ip):
        invalid = "invalid user " if user not in VALID_USERS else ""
        self._add(ts, f"Failed password for {invalid}{user} from {ip}")

    def accepted(self, ts, user, ip):
        self._add(ts, f"Accepted password for {user} from {ip}")

    def _add(self, ts, text):
        pid = self.rng.randint(1000, 65000)
        port = self.rng.randint(1024, 65535)
        ts = ts.replace(microsecond=0)
        line = (f"{MONTHS[ts.month - 1]} {ts.day:>2} {ts:%H:%M:%S} "
                f"ubuntu sshd[{pid}]: {text} port {port} ssh2")
        self.rows.append((ts, line))


def _random_public_ip(rng, used):
    while True:
        ip = (f"{rng.choice([45, 91, 103, 141, 185, 193, 212])}."
              f"{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}")
        if ip not in used:
            used.add(ip)
            return ip


def _benign_login(b, rng, start, user, ip, kind, fail_weights, episodes):
    """Typos followed by a success; sometimes the user gives up."""
    fails = rng.choices(range(len(fail_weights)), weights=fail_weights)[0]
    ts = start
    for _ in range(fails):
        b.failed(ts, user, ip)
        ts += timedelta(seconds=rng.uniform(4, 12))
    gave_up = fails > 0 and rng.random() < 0.1
    if not gave_up:
        b.accepted(ts, user, ip)
    episodes.append(Episode(kind, start.replace(microsecond=0),
                            ts.replace(microsecond=0), ip, user))


def _generate_benign(b, rng, begin, days, per_day, episodes):
    home_ip = {u: f"10.0.1.{i + 10}" for i, u in enumerate(VALID_USERS)}

    for day in range(days):
        midnight = begin + timedelta(days=day)

        # ordinary logins spread over the day
        for _ in range(per_day):
            user = rng.choice(VALID_USERS)
            start = midnight + timedelta(seconds=rng.uniform(0, 86000))
            _benign_login(b, rng, start, user, home_ip[user], "normal",
                          [0.80, 0.12, 0.05, 0.02, 0.01], episodes)

        # hard case 1: morning rush behind one shared (NAT) address
        rush = midnight + timedelta(hours=8, minutes=55 + rng.uniform(0, 5))
        for user in STAFF:
            start = rush + timedelta(seconds=rng.uniform(0, 20 * 60))
            _benign_login(b, rng, start, user, NAT_IP, "office_nat",
                          [0.5, 0.3, 0.2], episodes)

        # hard case 2: a misconfigured script fails every ~15 seconds
        if rng.random() < 0.5:
            start = midnight + timedelta(seconds=rng.uniform(0, 80000))
            ts = start
            for _ in range(8):
                b.failed(ts, "backup", SCRIPT_IP)
                ts += timedelta(seconds=15 + rng.uniform(-2, 2))
            episodes.append(Episode("misconfigured_script", start.replace(microsecond=0),
                                    ts.replace(microsecond=0), SCRIPT_IP, "backup"))


def _generate_attack(b, rng, kind, attack_id, start, used_ips):
    attack = Attack(attack_id, kind, start, start)
    ts = start

    if kind in ("brute_force", "brute_force_success"):
        ip = _random_public_ip(rng, used_ips)
        user = rng.choice(["root", "admin", "ubuntu", "deploy"])
        attack.ips, attack.usernames = {ip}, {user}
        for _ in range(rng.randint(30, 150)):
            b.failed(ts, user, ip)
            ts += timedelta(seconds=rng.uniform(0.5, 3))
        if kind == "brute_force_success":
            b.accepted(ts, user, ip)  # the guess finally worked

    elif kind == "password_spraying":
        ip = _random_public_ip(rng, used_ips)
        names = rng.sample(COMMON_NAMES, rng.randint(12, 30))
        attack.ips, attack.usernames = {ip}, set(names)
        for name in names:
            b.failed(ts, name, ip)
            ts += timedelta(seconds=rng.uniform(8, 25))

    elif kind == "distributed":
        user = rng.choice(["root", "admin", "ubuntu"])
        ips = [_random_public_ip(rng, used_ips) for _ in range(rng.randint(5, 12))]
        attack.ips, attack.usernames = set(ips), {user}
        span = rng.uniform(20, 50)
        for ip in ips:
            for _ in range(rng.randint(2, 4)):  # always below the per-IP threshold
                b.failed(start + timedelta(seconds=rng.uniform(0, span)), user, ip)
        ts = start + timedelta(seconds=span)

    elif kind == "slow_low":
        ip = _random_public_ip(rng, used_ips)
        user = rng.choice(["root", "admin"])
        attack.ips, attack.usernames = {ip}, {user}
        for _ in range(rng.randint(20, 30)):
            b.failed(ts, user, ip)
            ts += timedelta(seconds=rng.uniform(90, 180))

    attack.end = ts.replace(microsecond=0)
    attack.start = start.replace(microsecond=0)
    return attack


def generate_dataset(seed=0, days=3, start=datetime(2026, 11, 20),
                     benign_per_day=150, attacks_per_day=5):
    """Return (log_lines, attacks, episodes). Same seed -> same dataset."""
    rng = random.Random(seed)
    b = _Builder(rng)
    episodes, attacks = [], []

    _generate_benign(b, rng, start, days, benign_per_day, episodes)

    used_ips = set()
    total = days * attacks_per_day
    kinds = [ATTACK_KINDS[i % len(ATTACK_KINDS)] for i in range(total)]
    rng.shuffle(kinds)
    for i, kind in enumerate(kinds):
        # leave room at the end of the period for the longest (slow) attack
        begin = start + timedelta(seconds=rng.uniform(0, days * 86400 - 3 * 3600))
        attacks.append(_generate_attack(b, rng, kind, i + 1, begin, used_ips))

    b.rows.sort(key=lambda row: row[0])
    return [line for _, line in b.rows], attacks, episodes


def save_dataset(lines, attacks, episodes, log_path, labels_path):
    Path(log_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    labels = {
        "attacks": [
            {"id": a.id, "kind": a.kind, "start": str(a.start), "end": str(a.end),
             "ips": sorted(a.ips), "usernames": sorted(a.usernames)}
            for a in attacks
        ],
        "benign_episodes": [
            {"kind": e.kind, "start": str(e.start), "end": str(e.end),
             "ip": e.ip, "username": e.username}
            for e in episodes
        ],
    }
    Path(labels_path).write_text(json.dumps(labels, indent=1), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Synthetic labelled SSH log generator")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--days", type=int, default=3)
    args = parser.parse_args()

    lines, attacks, episodes = generate_dataset(seed=args.seed, days=args.days)
    out = Path(__file__).parent / "data"
    save_dataset(lines, attacks, episodes,
                 out / "synthetic_auth.log", out / "synthetic_labels.json")
    print(f"Log lines: {len(lines)} | attacks: {len(attacks)} | "
          f"benign episodes: {len(episodes)}")
    print("Saved: data/synthetic_auth.log, data/synthetic_labels.json")
