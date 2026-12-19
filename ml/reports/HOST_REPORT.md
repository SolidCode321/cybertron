# Host (process) model report

Feature version 1, model RandomForestClassifier(class_weight=balanced), trained 2026-12-19T10:00:20+00:00.
Sources: BETH:beth.

Data: 9356 processes (390 malicious) on 19 hosts;
host-grouped split train/val/test = 3799/2284/3273
(38 malicious in test). Threshold 0.946, chosen on validation
for FPR <= 1%.

| split | precision | recall | F1 | FPR |
|---|---|---|---|---|
| validation | 0.111 | 0.222 | 0.148 | 0.0070 |
| test | 0.700 | 0.553 | 0.618 | 0.0028 |

Test confusion matrix: TN 3226, FP 9, FN 17, TP 21.

## Feature importances
| feature | importance |
|---|---|
| uid_system | 0.381 |
| uid_root | 0.211 |
| n_open_files | 0.127 |
| name_entropy | 0.099 |
| name_len | 0.055 |
| parent_is_shell | 0.040 |
| name_is_shell | 0.019 |
| ppid_init | 0.018 |
| argc | 0.017 |
| parent_is_net_service | 0.015 |
| children | 0.009 |
| mnt_ns_host | 0.008 |
| threads | 0.001 |
| pid_low | 0.000 |
| exe_in_tmp | 0.000 |
| n_connections | 0.000 |
| n_outbound_uncommon_port | 0.000 |
| exe_deleted | 0.000 |
| name_is_known_tool | 0.000 |
| cmdline_has_devtcp | 0.000 |
| cmdline_has_download_exec | 0.000 |

## Caveats
- BETH is one honeypot campaign (a single attack family) on a small host set; high scores
  mostly show that this attack is separable, not that unseen attacks are caught.
- BETH records kernel syscalls; our agent polls psutil/proc events, so connection, open-file
  and thread counts differ in distribution (domain shift). Lab data is small.
- Host-grouped split prevents leakage across hosts but the test set is still few hosts.
- BETH per-host 2021may files lack threadId/mountNamespace (neutral defaults used), and only
  2 of its 6 hosts carry evil labels; validation holds very few malicious processes, so the
  threshold and validation numbers are noisy.
- Rules tier (`host_rules`) remains the primary defence for known-bad patterns.
