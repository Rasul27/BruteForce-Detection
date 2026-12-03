"""Compare the three detection methods on labelled synthetic data.

Definitions (used in the thesis):
  * An ATTACK is DETECTED if at least one alert overlaps it in time
    (+/- tolerance) and points at one of its IPs or accounts.
  * An ALERT is a TRUE POSITIVE if it matches some attack, else a FALSE POSITIVE.
  * Precision = TP alerts / all alerts
  * Recall    = detected attacks / all attacks
  * FPR       = benign login episodes hit by a false-positive alert
                / all benign login episodes

Usage:  python evaluate.py --seeds 10 --days 3
"""
import argparse
import statistics
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from detectors import detect_account_bruteforce, detect_ip_bruteforce, detect_risk_based
from generate_dataset import ATTACK_KINDS, generate_dataset
from log_parser import parse_log_line

TOLERANCE = timedelta(seconds=30)

def detect_combined(events):
    """All three methods together: an attack counts if any of them sees it."""
    alerts = (detect_ip_bruteforce(events)
              + detect_account_bruteforce(events)
              + detect_risk_based(events))
    return sorted(alerts, key=lambda a: a.start)


METHODS = {
    "IP-Based": detect_ip_bruteforce,
    "Account-Aware": detect_account_bruteforce,
    "Risk-Based": detect_risk_based,
    "Combined (all 3)": detect_combined,
}


def _overlaps(a_start, a_end, b_start, b_end, tolerance=TOLERANCE):
    return a_start - tolerance <= b_end and b_start - tolerance <= a_end


def alert_matches_attack(alert, attack):
    same_entity = (
        (alert.ip_address is not None and alert.ip_address in attack.ips)
        or (alert.username is not None and alert.username in attack.usernames)
    )
    return same_entity and _overlaps(alert.start, alert.end, attack.start, attack.end)


def alert_hits_episode(alert, episode):
    same_entity = (
        (alert.ip_address is not None and alert.ip_address == episode.ip)
        or (alert.username is not None and alert.username == episode.username)
    )
    return same_entity and _overlaps(alert.start, alert.end, episode.start, episode.end, timedelta(0))


def score_method(alerts, attacks, episodes):
    """Raw counts for one method on one dataset."""
    tp_alerts = 0
    false_alerts = []
    for alert in alerts:
        if any(alert_matches_attack(alert, a) for a in attacks):
            tp_alerts += 1
        else:
            false_alerts.append(alert)

    detected = defaultdict(int)
    total = defaultdict(int)
    for attack in attacks:
        total[attack.kind] += 1
        if any(alert_matches_attack(al, attack) for al in alerts):
            detected[attack.kind] += 1

    flagged = sum(
        1 for ep in episodes if any(alert_hits_episode(al, ep) for al in false_alerts)
    )

    return {
        "alerts": len(alerts),
        "tp_alerts": tp_alerts,
        "detected": detected,
        "total": total,
        "flagged_episodes": flagged,
        "episodes": len(episodes),
    }


def ratios(raw):
    n_attacks = sum(raw["total"].values())
    precision = raw["tp_alerts"] / raw["alerts"] if raw["alerts"] else None
    recall = sum(raw["detected"].values()) / n_attacks if n_attacks else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else (0.0 if precision is not None else None))
    fpr = raw["flagged_episodes"] / raw["episodes"] if raw["episodes"] else None
    return {"precision": precision, "recall": recall, "f1": f1, "fpr": fpr,
            "alerts": raw["alerts"]}


def load_events(lines, year):
    events = [parse_log_line(line, year) for line in lines]
    return [e for e in events if e is not None]


def run_experiment(seeds, days):
    per_seed = {m: [] for m in METHODS}
    kind_detected = {m: defaultdict(int) for m in METHODS}
    kind_total = {m: defaultdict(int) for m in METHODS}

    for seed in range(seeds):
        lines, attacks, episodes = generate_dataset(seed=seed, days=days)
        events = load_events(lines, year=2026)  # goes through the real parser

        for name, detect in METHODS.items():
            raw = score_method(detect(events), attacks, episodes)
            per_seed[name].append(ratios(raw))
            for kind, n in raw["total"].items():
                kind_total[name][kind] += n
                kind_detected[name][kind] += raw["detected"][kind]

    return per_seed, kind_detected, kind_total


def _mean_std(values, percent=False):
    values = [v for v in values if v is not None]
    if not values:
        return "-"
    k, unit, digits = (100, "%", 2) if percent else (1, "", 2)
    mean = statistics.mean(values) * k
    if len(values) == 1:
        return f"{mean:.{digits}f}{unit}"
    return f"{mean:.{digits}f}{unit} ± {statistics.stdev(values) * k:.{digits}f}{unit}"


def build_report(per_seed, kind_detected, kind_total, seeds, days):
    out = [f"# Detection results ({seeds} synthetic datasets x {days} days)", ""]
    out += ["| Method | Precision | Recall | F1 | FPR | Alerts / dataset |",
            "|---|---|---|---|---|---|"]
    for name, rows in per_seed.items():
        out.append(
            f"| {name} | {_mean_std([r['precision'] for r in rows])} "
            f"| {_mean_std([r['recall'] for r in rows])} "
            f"| {_mean_std([r['f1'] for r in rows])} "
            f"| {_mean_std([r['fpr'] for r in rows], percent=True)} "
            f"| {statistics.mean(r['alerts'] for r in rows):.1f} |"
        )

    out += ["", "## Recall by attack type", "",
            "| Method | " + " | ".join(ATTACK_KINDS) + " |",
            "|---|" + "---|" * len(ATTACK_KINDS)]
    for name in per_seed:
        cells = []
        for kind in ATTACK_KINDS:
            total = kind_total[name][kind]
            cells.append(f"{kind_detected[name][kind] / total:.2f}" if total else "-")
        out.append(f"| {name} | " + " | ".join(cells) + " |")

    out += ["", "Values are mean ± std over datasets; recall by type is pooled.", ""]
    return "\n".join(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate the three detectors")
    parser.add_argument("--seeds", type=int, default=10)
    parser.add_argument("--days", type=int, default=3)
    args = parser.parse_args()

    results = run_experiment(args.seeds, args.days)
    report = build_report(*results, args.seeds, args.days)
    print(report)

    out = Path(__file__).parent / "reports"
    out.mkdir(exist_ok=True)
    (out / "results.md").write_text(report, encoding="utf-8")
    print("Saved: reports/results.md")
