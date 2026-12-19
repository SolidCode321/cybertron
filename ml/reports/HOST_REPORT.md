# Host (process) model report

Feature version 2, model RandomForestClassifier(class_weight=balanced), trained 2026-12-19T10:25:43+00:00.
Sources: BETH:beth, lab:lab_r1.jsonl.

Data: 10118 processes (444 malicious) on 20 hosts;
host-grouped split train/val/test = 4561/2284/3273
(38 malicious in test). Threshold 0.796, chosen on validation
for FPR <= 1%.

| split | precision | recall | F1 | FPR |
|---|---|---|---|---|
| validation | 0.000 | 0.000 | 0.000 | 0.0057 |
| test | 0.677 | 0.553 | 0.609 | 0.0031 |

Test confusion matrix: TN 3225, FP 10, FN 17, TP 21.

## Feature importances
| feature | importance |
|---|---|
| uid_root | 0.375 |
| n_open_files | 0.188 |
| parent_is_shell | 0.114 |
| argc | 0.109 |
| ppid_init | 0.048 |
| name_is_shell | 0.048 |
| parent_is_net_service | 0.038 |
| mnt_ns_host | 0.034 |
| children | 0.024 |
| threads | 0.009 |
| cmdline_has_devtcp | 0.007 |
| cmdline_has_download_exec | 0.002 |
| n_connections | 0.001 |
| exe_in_tmp | 0.001 |
| n_outbound_uncommon_port | 0.001 |
| name_is_known_tool | 0.001 |
| pid_low | 0.000 |
| exe_deleted | 0.000 |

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
