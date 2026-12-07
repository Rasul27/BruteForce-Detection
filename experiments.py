"""Threshold / window sweeps, tuning on separate data, and failure analysis.

Protocol (this is what protects the results from over-fitting):
  1. TUNING seeds (default 0-4): try many parameter settings, pick the best
     setting of each method by F1.
  2. TEST seeds (default 5-9): never used for tuning. Default and tuned
     settings of every method are compared here.
  3. FAILURE ANALYSIS on the test seeds: for every attack a method missed,
     measure how close the data came to the alert condition.

Usage:  python experiments.py --days 3
"""
import argparse
import csv
import statistics
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

from detectors import detect_account_bruteforce, detect_ip_bruteforce, detect_risk_based
from evaluate import (METHODS, alert_matches_attack, load_datasets, ratios,
                      score_method)
from generate_dataset import ATTACK_KINDS
from models import FAILED

TUNE_SEEDS = range(0, 5)
TEST_SEEDS = range(5, 10)

THRESHOLDS = [3, 5, 8, 10]
WINDOWS = [60, 300, 600, 1800, 3600]
RISK_SCORES = [40, 50, 60, 70, 80]
RISK_WINDOWS = [300, 600, 1800, 3600]


def pooled(detect, datasets):
    """Metrics over all datasets together (counts are summed first)."""
    keys = ("alerts", "tp_alerts", "flagged_episodes", "episodes")
    sums = dict.fromkeys(keys, 0)
    detected, total = defaultdict(int), defaultdict(int)
    for events, attacks, episodes in datasets:
        raw = score_method(detect(events), attacks, episodes)
        for k in keys:
            sums[k] += raw[k]
        for kind, n in raw["total"].items():
            total[kind] += n
            detected[kind] += raw["detected"][kind]
    sums["detected"], sums["total"] = detected, total
    return ratios(sums)


def _fmt(x, percent=False):
    if x is None:
        return "-"
    return f"{x * 100:.2f}%" if percent else f"{x:.2f}"


def sweep(datasets):
    """Return rows: (method, parameters-dict, label, metrics)."""
    rows = []
    for t in THRESHOLDS:
        for w in WINDOWS:
            rows.append(("IP-Based", {"threshold": t, "window_seconds": w}, f"{t} / {w}s",
                         pooled(lambda e, t=t, w=w: detect_ip_bruteforce(e, t, w), datasets)))
            rows.append(("Account-Aware", {"threshold": t, "window_seconds": w}, f"{t} / {w}s",
                         pooled(lambda e, t=t, w=w: detect_account_bruteforce(e, t, w), datasets)))
    for s in RISK_SCORES:
        for w in RISK_WINDOWS:
            rows.append(("Risk-Based", {"min_score": s, "window_seconds": w}, f"score {s} / {w}s",
                         pooled(lambda e, s=s, w=w: detect_risk_based(e, window_seconds=w, min_score=s),
                                datasets)))
    return rows


def best_of(rows, method):
    candidates = [r for r in rows if r[0] == method and r[3]["f1"] is not None]
    # best F1; on a tie, fewer false positives, then fewer alerts
    return max(candidates, key=lambda r: (round(r[3]["f1"], 4), -(r[3]["fpr"] or 0), -r[3]["alerts"]))


def make_detector(method, params):
    if method == "IP-Based":
        return lambda e: detect_ip_bruteforce(e, **params)
    if method == "Account-Aware":
        return lambda e: detect_account_bruteforce(e, **params)
    return lambda e: detect_risk_based(e, **params)


def max_in_window(times, window):
    best, left = 0, 0
    for right in range(len(times)):
        while times[right] - times[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def observed_ip(events, attack, window_s):
    window = timedelta(seconds=window_s)
    best = 0
    for ip in attack.ips:
        times = sorted(e.timestamp for e in events if e.status == FAILED and e.ip_address == ip
                       and attack.start <= e.timestamp <= attack.end)
        best = max(best, max_in_window(times, window))
    return best


def observed_account(events, attack, window_s):
    window = timedelta(seconds=window_s)
    best = 0
    for user in attack.usernames:
        times = sorted(e.timestamp for e in events if e.status == FAILED and e.username == user
                       and attack.start <= e.timestamp <= attack.end)
        best = max(best, max_in_window(times, window))
    return best


def failure_analysis(datasets):
    """For each missed attack: how close did the data come to the alert rule?"""
    configs = [
        ("Fail2ban default (5/10 min)", "failures per IP", 5, lambda ev, at: observed_ip(ev, at, 600),
         METHODS["Fail2ban default (5/10 min)"]),
        ("IP-Based (5/60 s)", "failures per IP", 5, lambda ev, at: observed_ip(ev, at, 60),
         METHODS["IP-Based (5/60 s)"]),
        ("Account-Aware (5/60 s)", "failures per account", 5, lambda ev, at: observed_account(ev, at, 60),
         METHODS["Account-Aware (5/60 s)"]),
    ]
    rows = []
    for name, unit, needed, observe, detect in configs:
        missed, total, values = defaultdict(int), defaultdict(int), defaultdict(list)
        for events, attacks, _ in datasets:
            alerts = detect(events)
            for attack in attacks:
                total[attack.kind] += 1
                if not any(alert_matches_attack(a, attack) for a in alerts):
                    missed[attack.kind] += 1
                    values[attack.kind].append(observe(events, attack))
        for kind in ATTACK_KINDS:
            if missed[kind]:
                rows.append((name, kind, f"{missed[kind]}/{total[kind]}", f"{needed} {unit}",
                             f"{statistics.median(values[kind]):g}"))

    # risk-based: the highest score reached around each missed attack
    missed, total, values = defaultdict(int), defaultdict(int), defaultdict(list)
    for events, attacks, _ in datasets:
        alerts = detect_risk_based(events)
        low = detect_risk_based(events, min_score=1)
        for attack in attacks:
            total[attack.kind] += 1
            if not any(alert_matches_attack(a, attack) for a in alerts):
                missed[attack.kind] += 1
                scores = [a.risk_score for a in low if alert_matches_attack(a, attack)]
                values[attack.kind].append(max(scores) if scores else 0)
    for kind in ATTACK_KINDS:
        if missed[kind]:
            rows.append(("Risk-Based (proposed)", kind, f"{missed[kind]}/{total[kind]}",
                         "score 50", f"{statistics.median(values[kind]):g}"))
    return rows


def build_report(tune_rows, tuned, test_default, test_tuned, fa_rows, days):
    out = [f"# Experiments ({days}-day datasets)", "",
           f"Tuning seeds: {TUNE_SEEDS.start}-{TUNE_SEEDS.stop - 1}. "
           f"Test seeds: {TEST_SEEDS.start}-{TEST_SEEDS.stop - 1} (never used for tuning).", "",
           "## 1. Sweep on tuning seeds", "",
           "| Method | Setting | Precision | Recall | F1 | FPR | Alerts |", "|---|---|---|---|---|---|---|"]
    for method, _, label, m in tune_rows:
        out.append(f"| {method} | {label} | {_fmt(m['precision'])} | {_fmt(m['recall'])} "
                   f"| {_fmt(m['f1'])} | {_fmt(m['fpr'], True)} | {m['alerts']} |")

    out += ["", "## 2. Default vs tuned setting on TEST seeds", "",
            "| Method | Setting | Precision | Recall | F1 | FPR |", "|---|---|---|---|---|---|"]
    for method in ("IP-Based", "Account-Aware", "Risk-Based"):
        d, t = test_default[method], test_tuned[method]
        default_label = "5 / 60s" if method != "Risk-Based" else "score 50 / 600s"
        out.append(f"| {method} | default ({default_label}) | {_fmt(d['precision'])} | {_fmt(d['recall'])} "
                   f"| {_fmt(d['f1'])} | {_fmt(d['fpr'], True)} |")
        out.append(f"| {method} | tuned ({tuned[method][2]}) | {_fmt(t['precision'])} | {_fmt(t['recall'])} "
                   f"| {_fmt(t['f1'])} | {_fmt(t['fpr'], True)} |")

    out += ["", "## 3. Failure analysis on TEST seeds", "",
            "For every method and attack type that was missed at least once: how many "
            "attacks were missed, what the alert rule needs, and the median of what the "
            "data actually reached during the missed attacks.", "",
            "| Method | Attack type | Missed | Rule needs | Observed (median max) |", "|---|---|---|---|---|"]
    for row in fa_rows:
        out.append("| " + " | ".join(row) + " |")
    out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Sweeps, tuning and failure analysis")
    parser.add_argument("--days", type=int, default=3)
    args = parser.parse_args()

    tune_data = load_datasets(TUNE_SEEDS, args.days)
    test_data = load_datasets(TEST_SEEDS, args.days)

    tune_rows = sweep(tune_data)
    tuned = {m: best_of(tune_rows, m) for m in ("IP-Based", "Account-Aware", "Risk-Based")}

    default_detectors = {"IP-Based": METHODS["IP-Based (5/60 s)"],
                         "Account-Aware": METHODS["Account-Aware (5/60 s)"],
                         "Risk-Based": METHODS["Risk-Based (proposed)"]}
    test_default = {m: pooled(d, test_data) for m, d in default_detectors.items()}
    test_tuned = {m: pooled(make_detector(m, tuned[m][1]), test_data) for m in tuned}
    fa_rows = failure_analysis(test_data)

    report = build_report(tune_rows, tuned, test_default, test_tuned, fa_rows, args.days)
    print(report)

    out = Path(__file__).parent / "reports"
    out.mkdir(exist_ok=True)
    (out / "experiments.md").write_text(report, encoding="utf-8")
    with open(out / "sweep_tuning.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["method", "setting", "precision", "recall", "f1", "fpr", "alerts"])
        for method, _, label, m in tune_rows:
            w.writerow([method, label, m["precision"], m["recall"], m["f1"], m["fpr"], m["alerts"]])
    print("Saved: reports/experiments.md, reports/sweep_tuning.csv")
