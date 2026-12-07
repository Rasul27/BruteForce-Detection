# SSH Brute-Force Detection

Diploma project (Ala-Too International University): detection of brute-force login
attempts in SSH logs and comparison of detection methods on labelled data.

| # | Method | Idea |
|---|--------|------|
| 1 | IP-based | N failed logins from one IP in a time window |
| 2 | Account-aware | N failed logins on one account from any IP (finds distributed attacks) |
| 3 | Risk-based (proposed) | score from volume, speed, spread over accounts / IPs, success after failures |
| - | Fail2ban default | baseline from practice: 5 failures in 10 minutes |

## Run
```
python main.py                                   # data/sample_auth.log
python main.py data/risk_test.log --year 2026
python generate_dataset.py --seed 1 --days 3     # one labelled synthetic log
python evaluate.py --seeds 10 --days 3           # Precision / Recall / FPR table
python experiments.py --days 3                   # sweeps, tuning/test split, failure analysis
python -m pytest
```

## Structure
```
log_parser.py        auth.log -> Event objects
models.py            Event, Alert
detectors/           the three methods (+ common.py with the sliding window)
generate_dataset.py  synthetic logs with ground-truth labels (5 attack types, hard negatives)
evaluate.py          Precision / Recall / F1 / FPR, recall per attack type
experiments.py       threshold & window sweeps, tuning seeds vs test seeds, failure analysis
tests/               unit tests
reports/             results.md, experiments.md, sweep_tuning.csv
```

## Experimental protocol
* Ground truth is created by the generator, before any detector runs.
* Datasets 0-4 are used to choose parameters, datasets 5-9 only to report results.
* Every dataset passes through the real log parser.
* Synthetic data: proportions and hard cases are assumptions, to be checked on real logs.

## Roadmap
- [x] parser, three detectors, Fail2ban baseline, tests
- [x] labelled synthetic log generator + Precision / Recall / FPR
- [x] sweeps, tuning/test split, failure analysis
- [ ] real logs (VPS / honeypot)
- [ ] SQLite storage
- [ ] REST API
- [ ] Streamlit dashboard
- [ ] Telegram alerts
