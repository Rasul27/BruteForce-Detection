from datetime import datetime, timedelta

from evaluate import load_datasets
from experiments import (TEST_SEEDS, TUNE_SEEDS, best_of, max_in_window, pooled,
                         sweep)
from detectors import detect_ip_bruteforce


def test_tuning_and_test_seeds_do_not_overlap():
    assert not set(TUNE_SEEDS) & set(TEST_SEEDS)


def test_max_in_window():
    t0 = datetime(2026, 1, 1)
    times = [t0 + timedelta(seconds=s) for s in (0, 10, 20, 200, 205)]
    assert max_in_window(times, timedelta(seconds=30)) == 3
    assert max_in_window(times, timedelta(seconds=10)) == 2
    assert max_in_window([], timedelta(seconds=10)) == 0


def test_pooled_metrics_have_expected_keys():
    data = load_datasets([0], days=1)
    m = pooled(detect_ip_bruteforce, data)
    assert set(m) == {"precision", "recall", "f1", "fpr", "alerts"}
    assert 0 <= m["recall"] <= 1


def test_sweep_and_best_setting():
    data = load_datasets([0], days=1)
    rows = sweep(data)
    assert {r[0] for r in rows} == {"IP-Based", "Account-Aware", "Risk-Based"}
    best = best_of(rows, "IP-Based")
    assert best[3]["f1"] == max(r[3]["f1"] for r in rows if r[0] == "IP-Based")
