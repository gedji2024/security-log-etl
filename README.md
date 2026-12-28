# security-log-etl

Personal project, built with AI assistance. It loads public security logs (text and network flows) into a
Microsoft SQL Server star schema, and tests that the load can be repeated, interrupted and checked. It ran on one
machine with public data; it has never been used in production or for an employer.

## Problem

Security teams want to ask simple questions of messy logs: who is guessing passwords, which address is new, which
machine behaves oddly? The answers are only useful if no line is lost, counted twice or silently dropped.

## Method

```
files -> Python: read after the watermark, parse, type -> stg.* -> T-SQL MERGE -> dw.* star schema -> views, procedures
                              \-> bad lines with a reason -> etl.rejected_row
         one transaction per 50,000 lines: staging + dimensions + facts + rejects + batch log + watermark
```

- **Sources:** OpenSSH, Linux and Apache logs (unstructured) and five labelled network-flow files (CSV).
- **Star schema:** `fact_log_event` and `fact_net_flow`; dimensions for source, date, host, user, event type, label.
- **Incremental and idempotent:** the watermark stores the line number and byte offset. The key of a fact is
  (source, line number), because identical syslog lines are legitimate. `MERGE` inserts new lines, updates lines
  that a new parser reads differently, and leaves the others alone. A replaced or truncated file is refused.
- **Crash safety:** the watermark moves in the same transaction as the data, so they cannot disagree.
- **Quality:** five checks per source, written to `etl.dq_result`, including lines = facts + rejects.
- **Security questions in T-SQL:** `usp_failed_login_bursts` (sliding window with `LAG`, then gaps-and-islands),
  `v_first_seen_host`, `v_failed_logins_daily`, `usp_flow_windows`.
- **Detection:** one simple rule against simple baselines, with the split and metrics fixed first in
  [PROTOCOL.md](PROTOCOL.md).

## Results

This section is generated from the JSON files in `results/` by `python -m securitylog report`.

**In short:** no line was lost or duplicated, including after 20 forced kills. Three of the four benchmark queries
became much faster with indexes and one did not change. The detection rule is weak: it ranks infected machines
better than the flow count on the test scenarios, but about 9 alerts in 10 are false, it misses the infected machine
of scenario 48 completely, and it did worse than the flow count on the development scenarios.

<!-- results:start -->
### Loading

| Source | Lines in file | Rows in fact table | Rejected | Difference | Seconds |
|---|---:|---:|---:|---:|---:|
| openssh | 655,147 | 655,147 | 0 | 0 | 33.6 |
| linux | 25,567 | 25,567 | 0 | 0 | 1.1 |
| apache | 56,482 | 52,004 | 4,478 | 0 | 3.2 |
| ctu46 | 129,833 | 129,832 | 1 | 0 | 8.6 |
| ctu47 | 558,920 | 558,919 | 1 | 0 | 40.3 |
| ctu48 | 114,078 | 114,077 | 1 | 0 | 8.4 |
| ctu52 | 107,252 | 107,251 | 1 | 0 | 8.0 |
| ctu53 | 325,472 | 325,471 | 1 | 0 | 24.5 |
| **Total** | **1,972,751** | **1,968,268** | **4,483** | **0** | **127.8** |

Quality checks: 36 of 40 pass. Failed checks come from the source files and are kept visible:

- apache, rejected lines: 4,478 of 56,482 (7.9%, limit 1%)
- ctu47, impossible numeric value: 7 of 558,920 (0.0013%, limit 0%)
- ctu52, flow without a port: 8,221 of 107,252 (7.7%, limit 1%)
- linux, failed login without user or host: 1,041 of 25,567 (4.1%, limit 1%)

### Reliability (openssh + ctu46)

| Experiment | Lines read again | Rows inserted or updated | Same content as one clean load |
|---|---:|---:|---|
| Run the load a second time | 0 | 0 | yes |
| Delete the watermark, load again | 784,980 | 0 | yes |
| Files that grow in 3 steps (cut in mid-line) | n/a | n/a | yes |
| Loader killed 20 times (SIGKILL, random moment), then resumed | n/a | n/a | yes |

Inconsistent states found after the 20 kills: 0.

### Indexes

Median of 15 runs, warm cache, 95% bootstrap interval of the median.

| Query | Before (ms) | After (ms) | Logical reads before | After |
|---|---:|---:|---:|---:|
| failed logins per address, one day | 52.4 [51.9, 54.2] | 1.2 [1.2, 1.2] | 5,270 | 241 |
| log history of one address | 75.1 [47.5, 75.6] | 0.2 [0.2, 0.3] | 5,640 | 6 |
| flows of one host, 10 minutes | 62.6 [57.8, 65.6] | 22.9 [22.7, 23.3] | 15,928 | 54 |
| failed logins per day, all sources | 82.6 [82.3, 83.7] | 83.4 [82.8, 84.5] | 5,643 | 5,643 |

Cost: 114 MB of nonclustered indexes next to 166 MB of fact data; loading ctu46 takes 9.4 s with them and 8.4 s without (mean of 3 loads each).

### Security questions (OpenSSH log, no labels, so no accuracy claim)

- 345,063 failed logins in 198,019 lines. Counting lines and ignoring "message repeated N times" would miss 43% of them.
- 372 bursts (at least 20 failures in 5 minutes) from 131 addresses, out of 1,267 addresses seen; 0 followed by a successful login from the same address.
- The burst procedure takes 3.5 s on the full log.

### Detection on labelled flows (CTU-13, test scenarios 47, 48, 53)

| Score (threshold from development data) | Average precision | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Unanswered destinations (proposed rule) >= 5 | 0.100 [0.090, 0.157] | 0.099 [0.083, 0.115] | 0.408 [0.365, 0.452] | 0.157 [0.135, 0.181] |
| Number of flows (baseline) >= 3,658 | 0.016 [0.014, 0.025] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] |
| Distinct destinations (baseline) >= 11 | 0.046 [0.039, 0.072] | 0.050 [0.041, 0.059] | 0.498 [0.400, 0.544] | 0.090 [0.074, 0.105] |
| Bytes sent (baseline) >= 1,797,276 | 0.009 [0.007, 0.014] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] |
| Random order | 0.008 | | | |

Mean of the three scenarios, 95% time-block bootstrap intervals. Difference in average precision, proposed minus number of flows: 0.084 [0.074, 0.133].

| Scenario | Split | Windows | Botnet windows | Infected hosts | AP proposed | AP flows | False alerts of the proposed rule |
|---|---|---:|---:|---:|---:|---:|---:|
| ctu46 | dev | 2,587 | 21 | 1 | 0.092 | 0.024 | 108 |
| ctu52 | dev | 1,703 | 11 | 3 | 0.007 | 0.201 | 75 |
| ctu47 | test | 12,417 | 123 | 1 | 0.256 | 0.033 | 466 |
| ctu48 | test | 2,412 | 5 | 1 | 0.004 | 0.003 | 84 |
| ctu53 | test | 6,962 | 81 | 3 | 0.041 | 0.013 | 209 |
<!-- results:end -->

## Limits

- The 7 "impossible" flows of ctu47 are IPsec (ESP) flows: ESP has no ports, but the file has a number above 65,535
  in the port column. They are loaded and flagged, not corrected.
- One machine, one loader at a time (application lock), files of at most 73 MB. No scheduler, no Spark, no cloud,
  no streaming. Timings depend on the machine and use a warm cache.
- The indexes were chosen for the first three benchmark queries. They do not help a query that reads all days.
- Syslog lines have no year. 2017 (OpenSSH) and 2005 (Linux) are inferred from file dates and the matching Apache
  log. Time zones are unknown, so times are stored as written.
- Real logs may contain personal data (addresses, user names). They are public here; a real system would need
  access control, retention rules and probably masking.
- The detection test has few infected machines, reused across scenarios. "Background" traffic was not verified as
  clean. The intervals cover time variation only, not new malware families.
  In 8.6% of the bootstrap samples scenario 48 has no botnet minute and is left out of the mean, which pushes the
  intervals upwards.
- The tests use the `sa` account of a local container. A real deployment needs a low-privilege account and
  certificate validation.
- `MERGE` has known pitfalls under concurrency; here it runs under `HOLDLOCK` and one exclusive application lock.

## Run it

Needs Linux or macOS, Python 3.12, `make`, `openssl` and Docker. Starting the container accepts Microsoft's licence terms;
Developer Edition is free for development and test, not for production.

```bash
make reproduce   # start SQL Server, download about 175 MB, load, test everything, rebuild the results
make test        # unit tests and integration tests on SQL Server
make stop        # remove the container
```

`make reproduce` drops and recreates databases whose names start with `seclog`. To use another server, set
`MSSQL_HOST`, `MSSQL_PORT`, `MSSQL_USER` and `MSSQL_SA_PASSWORD`. If Docker needs sudo or has no bridge network:
`DOCKER="sudo docker" DOCKER_NETWORK="--network host" make reproduce`.

## Data and licences

No data is stored in this repository; the download script checks the SHA-256 of every file.

- **Loghub** (OpenSSH, Linux, Apache): <https://github.com/logpai/loghub>, files from
  <https://zenodo.org/records/8196385>. Zenodo lists CC BY 4.0; the Loghub licence text says "freely available for
  research or academic work" with citation. Check both before any other use. Zhu et al., "Loghub: A Large Collection
  of System Log Datasets for AI-driven Log Analytics", ISSRE 2023.
- **CTU-13**, scenarios 46, 47, 48, 52, 53 (folder numbers): <https://www.stratosphereips.org/datasets-ctu13>,
  CC BY according to <https://www.stratosphereips.org/datasets-overview>. Garcia et al., "An empirical comparison
  of botnet detection methods", Computers & Security 45, 2014, <https://doi.org/10.1016/j.cose.2014.05.011>.
- Log lines in `tests/` are synthetic.

Code: MIT licence.
