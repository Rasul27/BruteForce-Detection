# Detection results (10 synthetic datasets x 3 days)

| Method | Precision | Recall | F1 | FPR | Alerts / dataset |
|---|---|---|---|---|---|
| Fail2ban default (5/10 min) | 0.80 ± 0.06 | 0.80 ± 0.00 | 0.80 ± 0.03 | 2.27% ± 0.80% | 15.8 |
| IP-Based (5/60 s) | 0.89 ± 0.06 | 0.59 ± 0.02 | 0.71 ± 0.03 | 0.29% ± 0.15% | 12.4 |
| Account-Aware (5/60 s) | 0.87 ± 0.06 | 0.60 ± 0.00 | 0.71 ± 0.02 | 0.29% ± 0.15% | 10.4 |
| Risk-Based (proposed) | 0.74 ± 0.04 | 0.81 ± 0.02 | 0.77 ± 0.03 | 3.22% ± 0.82% | 16.5 |
| Combined (3 methods) | 0.82 ± 0.05 | 0.81 ± 0.02 | 0.81 ± 0.02 | 3.22% ± 0.82% | 39.3 |

## Recall by attack type

| Method | brute_force | brute_force_success | password_spraying | distributed | slow_low |
|---|---|---|---|---|---|
| Fail2ban default (5/10 min) | 1.00 | 1.00 | 1.00 | 0.00 | 1.00 |
| IP-Based (5/60 s) | 1.00 | 1.00 | 0.97 | 0.00 | 0.00 |
| Account-Aware (5/60 s) | 1.00 | 1.00 | 0.00 | 1.00 | 0.00 |
| Risk-Based (proposed) | 1.00 | 1.00 | 1.00 | 1.00 | 0.03 |
| Combined (3 methods) | 1.00 | 1.00 | 1.00 | 1.00 | 0.03 |

## Successful compromise flagged

Attacks of type brute_force_success where the alert says that a successful login followed the failures.

| Method | Flagged / total |
|---|---|
| Fail2ban default (5/10 min) | 0 / 30 |
| IP-Based (5/60 s) | 0 / 30 |
| Account-Aware (5/60 s) | 0 / 30 |
| Risk-Based (proposed) | 30 / 30 |
| Combined (3 methods) | 30 / 30 |

Values are mean ± std over datasets; recall by type is pooled.
