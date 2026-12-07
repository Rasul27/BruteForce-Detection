from datetime import datetime

from evaluate import (alert_matches_attack, load_events, ratios, run_experiment,
                      score_method)
from generate_dataset import Attack, generate_dataset
from log_parser import parse_log_line
from models import Alert


def test_same_seed_gives_same_dataset():
    a = generate_dataset(seed=5, days=1)[0]
    b = generate_dataset(seed=5, days=1)[0]
    c = generate_dataset(seed=6, days=1)[0]
    assert a == b
    assert a != c


def test_every_generated_line_is_parsed():
    lines, attacks, episodes = generate_dataset(seed=1, days=1)
    assert len(attacks) == 5          # one of each attack type per day
    assert len({a.kind for a in attacks}) == 5
    assert len(episodes) > 100
    assert all(parse_log_line(line, 2026) is not None for line in lines)


def test_log_is_chronological():
    lines, _, _ = generate_dataset(seed=2, days=1)
    times = [parse_log_line(line, 2026).timestamp for line in lines]
    assert times == sorted(times)


def test_successful_attack_ends_with_a_login():
    lines, attacks, _ = generate_dataset(seed=1, days=2)
    attack = next(a for a in attacks if a.kind == "brute_force_success")
    events = load_events(lines, 2026)
    ip = next(iter(attack.ips))
    assert any(e.ip_address == ip and e.status == "SUCCESS" for e in events)


def _attack():
    return Attack(1, "brute_force", datetime(2026, 11, 20, 10, 0, 0),
                  datetime(2026, 11, 20, 10, 5, 0), {"1.1.1.1"}, {"root"})


def test_alert_matching_needs_source_ip_and_time():
    t1, t2 = datetime(2026, 11, 20, 10, 1), datetime(2026, 11, 20, 10, 2)
    late1, late2 = datetime(2026, 11, 20, 18, 0), datetime(2026, 11, 20, 18, 1)
    assert alert_matches_attack(Alert("t", "HIGH", t1, t2, 5, source_ips={"1.1.1.1"}), _attack())
    assert not alert_matches_attack(Alert("t", "HIGH", t1, t2, 5, source_ips={"9.9.9.9"}), _attack())
    assert not alert_matches_attack(Alert("t", "HIGH", late1, late2, 5, source_ips={"1.1.1.1"}), _attack())


def test_same_account_alone_does_not_count_as_detection():
    """An alert about 'root' caused by a DIFFERENT attacker must not detect this attack."""
    t1, t2 = datetime(2026, 11, 20, 10, 1), datetime(2026, 11, 20, 10, 2)
    other = Alert("t", "HIGH", t1, t2, 5, username="root", source_ips={"9.9.9.9"})
    assert not alert_matches_attack(other, _attack())


def test_no_alerts_means_zero_recall():
    lines, attacks, episodes = generate_dataset(seed=3, days=1)
    r = ratios(score_method([], attacks, episodes))
    assert r["recall"] == 0
    assert r["precision"] is None
    assert r["fpr"] == 0


def test_blind_spots_of_each_method():
    """The finding the thesis is built on (pooled over a few datasets)."""
    per_seed, detected, total, compromise = run_experiment(seeds=4, days=3)

    def recall(method, kind):
        return detected[method][kind] / total[method][kind]

    ip, acc = "IP-Based (5/60 s)", "Account-Aware (5/60 s)"
    risk, f2b = "Risk-Based (proposed)", "Fail2ban default (5/10 min)"

    # a distributed attack is invisible per IP, visible per account
    assert recall(ip, "distributed") == 0
    assert recall(f2b, "distributed") == 0
    assert recall(acc, "distributed") > 0.9
    # spraying is invisible per account, visible per IP
    assert recall(acc, "password_spraying") < 0.2
    assert recall(ip, "password_spraying") > 0.8
    # the risk-based method sees both
    assert recall(risk, "distributed") > 0.9
    assert recall(risk, "password_spraying") > 0.9
    # plain brute force is found by everyone
    for method in (ip, acc, risk, f2b):
        assert recall(method, "brute_force") > 0.9
    # only the risk-based method says "someone got in"
    assert compromise[risk][0] >= 0.9 * compromise[risk][1]
    assert compromise[ip][0] == compromise[acc][0] == compromise[f2b][0] == 0
    # overall recall: risk-based beats both simple baselines
    def overall(method):
        return sum(detected[method].values()) / sum(total[method].values())
    assert overall(risk) > overall(ip) and overall(risk) > overall(acc)
