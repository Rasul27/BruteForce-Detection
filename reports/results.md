# Detection results (10 synthetic datasets x 3 days)

| Method | Precision | Recall | F1 | FPR | Alerts / dataset |
|---|---|---|---|---|---|
| IP-Based | 0.84 ± 0.08 | 0.47 ± 0.04 | 0.61 ± 0.04 | 0.29% ± 0.15% | 8.5 |
| Account-Aware | 0.82 ± 0.08 | 0.51 ± 0.03 | 0.63 ± 0.03 | 0.29% ± 0.15% | 7.4 |
| Risk-Based | 0.59 ± 0.06 | 0.50 ± 0.00 | 0.54 ± 0.03 | 3.18% ± 0.84% | 10.3 |
| Combined (all 3) | 0.73 ± 0.06 | 0.75 ± 0.00 | 0.74 ± 0.03 | 3.18% ± 0.84% | 26.2 |

## Recall by attack type

| Method | brute_force | password_spraying | distributed | slow_low |
|---|---|---|---|---|
| IP-Based | 1.00 | 0.90 | 0.00 | 0.00 |
| Account-Aware | 1.00 | 0.03 | 1.00 | 0.00 |
| Risk-Based | 1.00 | 1.00 | 0.00 | 0.00 |
| Combined (all 3) | 1.00 | 1.00 | 1.00 | 0.00 |

Values are mean ± std over datasets; recall by type is pooled.
