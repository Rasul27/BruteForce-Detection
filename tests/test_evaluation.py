from datetime import datetime

from evaluate import (alert_matches_attack, detect_combined, load_events,
                      ratios, run_experiment, score_method)
from generate_dataset import Attack, generate_dataset
from detectors import detect_ip_bruteforce
from log_parser import parse_log_line
from models import Alert, FAILED


def test_same_seed_gives_same_dataset():
    a = generate_dataset(seed=5, days=1)[0]
    b = generate_dataset(seed=5, days=1)[0]
    c = generate_dataset(seed=6, days=1)[0]
    assert a == b
    assert a != c


def test_every_generated_line_is_parsed():
    lines, attacks, episodes = generate_dataset(seed=1, days=1)
    assert len(attacks) == 4
    assert len(episodes) > 100
    assert all(parse_log_line(line, 2026) is not None for line in lines)


def test_log_is_chronological():
    lines, _, _ = generate_dataset(seed=2, days=1)
    times = [parse_log_line(line, 2026).timestamp for line in lines]
    assert times == sorted(times)


def test_alert_matching_needs_entity_and_time():
    attack = Attack(1, "brute_force", datetime(2026, 11, 20, 10, 0, 0),
                    datetime(2026, 11, 20, 10, 5, 0), {"1.1.1.1"}, {"root"})
    good = Alert("t", "HIGH", datetime(2026, 11, 20, 10, 1), datetime(2026, 11, 20, 10, 2),
                 5, ip_address="1.1.1.1")
    wrong_ip = Alert("t", "HIGH", datetime(2026, 11, 20, 10, 1), datetime(2026, 11, 20, 10, 2),
                     5, ip_address="9.9.9.9")
    wrong_time = Alert("t", "HIGH", datetime(2026, 11, 20, 18, 0), datetime(2026, 11, 20, 18, 1),
                       5, ip_address="1.1.1.1")
    assert alert_matches_attack(good, attack)
    assert not alert_matches_attack(wrong_ip, attack)
    assert not alert_matches_attack(wrong_time, attack)


def test_no_alerts_means_zero_recall():
    lines, attacks, episodes = generate_dataset(seed=3, days=1)
    raw = score_method([], attacks, episodes)
    r = ratios(raw)
    assert r["recall"] == 0
    assert r["precision"] is None
    assert r["fpr"] == 0


def test_blind_spots_of_each_method():
    """The finding the thesis is built on (pooled over a few datasets)."""
    per_seed, detected, total = run_experiment(seeds=4, days=3)

    def recall(method, kind):
        return detected[method][kind] / total[method][kind]

    # a distributed attack is invisible per IP, visible per account
    assert recall("IP-Based", "distributed") == 0
    assert recall("Account-Aware", "distributed") > 0.9
    # spraying is invisible per account, visible per IP / risk
    assert recall("Account-Aware", "password_spraying") < 0.2
    assert recall("Risk-Based", "password_spraying") > 0.9
    # plain brute force is found by everyone
    for method in ("IP-Based", "Account-Aware", "Risk-Based"):
        assert recall(method, "brute_force") > 0.9
    # the combination covers more than any single method
    best_single = max(
        sum(detected[m].values()) for m in ("IP-Based", "Account-Aware", "Risk-Based")
    )
    assert sum(detected["Combined (all 3)"].values()) > best_single
