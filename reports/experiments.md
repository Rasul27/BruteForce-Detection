# Experiments (3-day datasets)

Tuning seeds: 0-4. Test seeds: 5-9 (never used for tuning).

## 1. Sweep on tuning seeds

| Method | Setting | Precision | Recall | F1 | FPR | Alerts |
|---|---|---|---|---|---|---|
| IP-Based | 3 / 60s | 0.65 | 0.80 | 0.71 | 3.20% | 200 |
| Account-Aware | 3 / 60s | 0.40 | 0.60 | 0.48 | 2.82% | 112 |
| IP-Based | 3 / 300s | 0.66 | 1.00 | 0.80 | 5.22% | 239 |
| Account-Aware | 3 / 300s | 0.52 | 0.81 | 0.64 | 2.94% | 143 |
| IP-Based | 3 / 600s | 0.64 | 1.00 | 0.78 | 5.93% | 226 |
| Account-Aware | 3 / 600s | 0.47 | 0.83 | 0.60 | 3.20% | 132 |
| IP-Based | 3 / 1800s | 0.62 | 1.00 | 0.77 | 6.90% | 231 |
| Account-Aware | 3 / 1800s | 0.47 | 0.85 | 0.61 | 3.87% | 137 |
| IP-Based | 3 / 3600s | 0.61 | 1.00 | 0.76 | 7.78% | 236 |
| Account-Aware | 3 / 3600s | 0.47 | 0.88 | 0.61 | 4.75% | 144 |
| IP-Based | 5 / 60s | 0.89 | 0.60 | 0.72 | 0.29% | 62 |
| Account-Aware | 5 / 60s | 0.87 | 0.60 | 0.71 | 0.29% | 52 |
| IP-Based | 5 / 300s | 0.80 | 0.60 | 0.69 | 1.22% | 56 |
| Account-Aware | 5 / 300s | 0.87 | 0.60 | 0.71 | 0.29% | 52 |
| IP-Based | 5 / 600s | 0.83 | 0.80 | 0.81 | 1.89% | 75 |
| Account-Aware | 5 / 600s | 0.88 | 0.80 | 0.84 | 0.38% | 69 |
| IP-Based | 5 / 1800s | 0.78 | 0.80 | 0.79 | 2.86% | 77 |
| Account-Aware | 5 / 1800s | 0.86 | 0.80 | 0.83 | 0.63% | 70 |
| IP-Based | 5 / 3600s | 0.73 | 0.80 | 0.76 | 3.41% | 82 |
| Account-Aware | 5 / 3600s | 0.82 | 0.83 | 0.82 | 1.22% | 76 |
| IP-Based | 8 / 60s | 1.00 | 0.40 | 0.57 | 0.00% | 30 |
| Account-Aware | 8 / 60s | 1.00 | 0.60 | 0.75 | 0.00% | 45 |
| IP-Based | 8 / 300s | 0.87 | 0.60 | 0.71 | 0.29% | 52 |
| Account-Aware | 8 / 300s | 0.87 | 0.60 | 0.71 | 0.29% | 52 |
| IP-Based | 8 / 600s | 0.82 | 0.60 | 0.69 | 1.14% | 55 |
| Account-Aware | 8 / 600s | 0.87 | 0.60 | 0.71 | 0.29% | 52 |
| IP-Based | 8 / 1800s | 0.86 | 0.80 | 0.83 | 1.18% | 70 |
| Account-Aware | 8 / 1800s | 0.90 | 0.80 | 0.85 | 0.34% | 67 |
| IP-Based | 8 / 3600s | 0.86 | 0.80 | 0.83 | 1.18% | 70 |
| Account-Aware | 8 / 3600s | 0.91 | 0.81 | 0.86 | 0.34% | 67 |
| IP-Based | 10 / 60s | 1.00 | 0.40 | 0.57 | 0.00% | 30 |
| Account-Aware | 10 / 60s | 1.00 | 0.60 | 0.75 | 0.00% | 45 |
| IP-Based | 10 / 300s | 1.00 | 0.60 | 0.75 | 0.00% | 45 |
| Account-Aware | 10 / 300s | 1.00 | 0.60 | 0.75 | 0.00% | 45 |
| IP-Based | 10 / 600s | 1.00 | 0.60 | 0.75 | 0.00% | 45 |
| Account-Aware | 10 / 600s | 1.00 | 0.60 | 0.75 | 0.00% | 45 |
| IP-Based | 10 / 1800s | 1.00 | 0.80 | 0.89 | 0.00% | 60 |
| Account-Aware | 10 / 1800s | 0.98 | 0.80 | 0.88 | 0.08% | 61 |
| IP-Based | 10 / 3600s | 1.00 | 0.80 | 0.89 | 0.00% | 60 |
| Account-Aware | 10 / 3600s | 0.98 | 0.81 | 0.89 | 0.08% | 61 |
| Risk-Based | score 40 / 300s | 0.71 | 0.80 | 0.75 | 2.61% | 119 |
| Risk-Based | score 40 / 600s | 0.73 | 1.00 | 0.84 | 3.70% | 137 |
| Risk-Based | score 40 / 1800s | 0.71 | 1.00 | 0.83 | 4.54% | 140 |
| Risk-Based | score 40 / 3600s | 0.70 | 1.00 | 0.82 | 5.22% | 145 |
| Risk-Based | score 50 / 300s | 0.79 | 0.80 | 0.79 | 1.68% | 76 |
| Risk-Based | score 50 / 600s | 0.75 | 0.80 | 0.77 | 2.82% | 80 |
| Risk-Based | score 50 / 1800s | 0.77 | 1.00 | 0.87 | 3.45% | 97 |
| Risk-Based | score 50 / 3600s | 0.74 | 1.00 | 0.85 | 4.21% | 101 |
| Risk-Based | score 60 / 300s | 0.82 | 0.80 | 0.81 | 1.35% | 73 |
| Risk-Based | score 60 / 600s | 0.78 | 0.80 | 0.79 | 2.48% | 77 |
| Risk-Based | score 60 / 1800s | 0.76 | 0.80 | 0.78 | 3.11% | 79 |
| Risk-Based | score 60 / 3600s | 0.72 | 0.80 | 0.76 | 3.83% | 83 |
| Risk-Based | score 70 / 300s | 0.94 | 0.80 | 0.86 | 0.17% | 67 |
| Risk-Based | score 70 / 600s | 0.90 | 0.80 | 0.85 | 1.01% | 70 |
| Risk-Based | score 70 / 1800s | 0.88 | 0.80 | 0.84 | 1.30% | 72 |
| Risk-Based | score 70 / 3600s | 0.82 | 0.80 | 0.81 | 1.94% | 77 |
| Risk-Based | score 80 / 300s | 1.00 | 0.60 | 0.75 | 0.00% | 60 |
| Risk-Based | score 80 / 600s | 1.00 | 0.60 | 0.75 | 0.00% | 60 |
| Risk-Based | score 80 / 1800s | 1.00 | 0.60 | 0.75 | 0.00% | 60 |
| Risk-Based | score 80 / 3600s | 1.00 | 0.60 | 0.75 | 0.00% | 60 |

## 2. Default vs tuned setting on TEST seeds

| Method | Setting | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|
| IP-Based | default (5 / 60s) | 0.89 | 0.59 | 0.71 | 0.29% |
| IP-Based | tuned (10 / 1800s) | 1.00 | 0.80 | 0.89 | 0.00% |
| Account-Aware | default (5 / 60s) | 0.87 | 0.60 | 0.71 | 0.29% |
| Account-Aware | tuned (10 / 3600s) | 0.98 | 0.84 | 0.91 | 0.08% |
| Risk-Based | default (score 50 / 600s) | 0.72 | 0.81 | 0.76 | 3.62% |
| Risk-Based | tuned (score 50 / 1800s) | 0.75 | 1.00 | 0.86 | 4.46% |

## 3. Failure analysis on TEST seeds

For every method and attack type that was missed at least once: how many attacks were missed, what the alert rule needs, and the median of what the data actually reached during the missed attacks.

| Method | Attack type | Missed | Rule needs | Observed (median max) |
|---|---|---|---|---|
| Fail2ban default (5/10 min) | distributed | 15/15 | 5 failures per IP | 4 |
| IP-Based (5/60 s) | password_spraying | 1/15 | 5 failures per IP | 4 |
| IP-Based (5/60 s) | distributed | 15/15 | 5 failures per IP | 4 |
| IP-Based (5/60 s) | slow_low | 15/15 | 5 failures per IP | 1 |
| Account-Aware (5/60 s) | password_spraying | 15/15 | 5 failures per account | 1 |
| Account-Aware (5/60 s) | slow_low | 15/15 | 5 failures per account | 1 |
| Risk-Based (proposed) | slow_low | 14/15 | score 50 | 40 |
