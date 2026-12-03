# SSH Brute-Force Detection

Diploma project (Ala-Too International University): detection of brute-force login
attempts in SSH logs and comparison of three detection methods.

| # | Method | Idea |
|---|--------|------|
| 1 | IP-based | N failed logins from one IP in a time window |
| 2 | Account-aware | N failed logins on one account from any IP (finds distributed attacks) |
| 3 | Risk-based | score from volume, speed, number of targeted accounts |

## Run
```
python main.py                      # data/sample_auth.log
python main.py data/risk_test.log --year 2026
python -m pytest
```

## Structure
```
log_parser.py     parsing auth.log into Event objects
models.py         Event, Alert
detectors/        the three methods (+ common.py with the sliding window)
data/             sample logs
tests/            unit tests
reports/          experiment results (planned)
```

## Roadmap
- [x] parser, three detectors, tests
- [ ] labelled synthetic log generator + Precision / Recall / FPR
- [ ] SQLite storage
- [ ] REST API
- [ ] Streamlit dashboard
- [ ] Telegram alerts
