<div align="center">

# 🛡️ Security Telemetry Lakehouse

**Raw Windows attack logs → clean, tested tables → answers for the SOC.**

*Which hosts and users were targeted, what techniques were used, and when?*

[![CI](https://github.com/Ali141Abbas/security-telemetry-lakehouse/actions/workflows/ci.yml/badge.svg)](https://github.com/Ali141Abbas/security-telemetry-lakehouse/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![AWS RDS](https://img.shields.io/badge/AWS-RDS-FF9900?logo=amazonaws&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-dashboard-FF4B4B?logo=streamlit&logoColor=white)
![pytest](https://img.shields.io/badge/tests-112%20passing-0aac23?logo=pytest&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-c0392b)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![SQL](https://img.shields.io/badge/SQL-window%20functions-336791?logo=postgresql&logoColor=white)
![Plotly](https://img.shields.io/badge/Plotly-charts-3F4F75?logo=plotly&logoColor=white)
![pandas](https://img.shields.io/badge/pandas-150458?logo=pandas&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-CI-2088FF?logo=githubactions&logoColor=white)

<img src="docs/images/soc-overview.png" alt="SOC overview: headline numbers and events over time" width="100%">

</div>

---

## What this is

A small, production-shaped data platform that ingests **51,320 real Windows
Security, Sysmon and PowerShell events** recorded while researchers ran attack
techniques in a lab, and turns them into a layered PostgreSQL warehouse and a
SOC dashboard.

It's the work an **analytics engineer** or **security data engineer** does on
the job: take messy real-world data, load it into a cloud database, model it
with SQL, test it, and present it.

| | |
|---|---|
| **Data** | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets): 7 attack recordings, each labelled with its MITRE ATT&CK technique |
| **Warehouse** | PostgreSQL 16 (local Docker or Amazon RDS free tier) with `bronze`, `silver` and `gold` schemas |
| **Pipeline** | Plain Python and SQL files. No heavy frameworks, so every line is explainable |
| **Quality** | **51 SQL data-quality checks**, plus unit tests for the loader, every detection rule, the dashboard and the security controls |
| **Security** | Least-privilege read-only dashboard role, TLS-only remote connections, pinned dataset checksums. See [SECURITY.md](SECURITY.md) |
| **Detection** | Window-function burst detection and 9 command-line rules, mapped to MITRE ATT&CK |
| **Dashboard** | Streamlit + Plotly: a five-view SOC page on gold and a data-pipeline page, dark theme, colorblind-safe palette |

## Tech stack

| Area | Tools and techniques |
|---|---|
| **Languages** | Python 3.11+, SQL (PostgreSQL dialect), YAML |
| **Database** | PostgreSQL 16 (Docker locally, Amazon RDS in the cloud), psycopg 3 with `COPY` bulk loading |
| **Data modelling** | Medallion architecture (bronze, silver, gold), star schema (dimensions and facts), grain-first design |
| **SQL techniques** | Window functions with `RANGE` frames, gaps-and-islands, CTEs, regex matching, de-duplication across log sources |
| **Detection** | MITRE ATT&CK mapping, password-spray and brute-force bursts, 9 command-line rules for encoded PowerShell, LSASS dumps and more |
| **Data quality** | 51 SQL checks (completeness, uniqueness, valid values, relationships, custom rules), run with pytest |
| **Dashboard** | Streamlit, Plotly, pandas, colorblind-safe palette |
| **Security** | Least-privilege roles, TLS `verify-full`, SHA-256-pinned inputs, zip-bomb guards, parameterised SQL, CSV-injection guard |
| **DevOps** | GitHub Actions CI, throwaway Postgres service, SHA-pinned actions, pip-audit, Dependabot, Docker Compose, Make |

## Architecture

```mermaid
flowchart LR
    OTRF["OTRF Security-Datasets<br/><small>zipped JSON + ATT&CK metadata</small>"]
    DL["download.py"]
    LB["load_bronze.py<br/><small>COPY · idempotent</small>"]
    B[("bronze<br/><small>raw events, as recorded</small>")]
    S[("silver<br/><small>cleaned + typed</small>")]
    G[("gold<br/><small>star schema + detections</small>")]
    D["Streamlit<br/>SOC dashboard"]
    T{{"pytest checks"}}

    OTRF --> DL --> LB --> B -- "SQL" --> S -- "SQL" --> G --> D
    T -.- B & S & G

    classDef bronze fill:#3b2a1a,stroke:#c98a4b,color:#f3e2cf
    classDef silver fill:#252b36,stroke:#b8c2d3,color:#e6e9ef
    classDef gold fill:#3a3014,stroke:#e3b341,color:#fbefc7
    class B bronze
    class S silver
    class G gold
```

Bronze keeps every event untouched, so silver and gold can always be rebuilt if
a transformation has a bug. Design decisions and trade-offs are in
[docs/architecture.md](docs/architecture.md).

## Dashboard

Two pages. **SOC overview** answers the project's question with the five views
from the brief, reading only gold. **Data pipeline** shows how raw logs became
those tables. A technique and host filter above the SOC views updates all of them.

<table>
<tr>
<td colspan="2"><img src="docs/images/soc-overview.png" alt="SOC overview: filters, headline numbers and events over time"><br><sub><b>1–2. Headline numbers and events over time.</b> Each recording is aligned to its own start so attack bursts line up; ◆ marks the moment a suspicious command ran.</sub></td>
</tr>
<tr>
<td colspan="2"><img src="docs/images/soc-techniques.png" alt="Techniques observed and technique by host matrix"><br><sub><b>3. Techniques observed.</b> Events per ATT&CK technique with its detections, plus which hosts each technique touched.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/soc-bursts.png" alt="Failed-logon burst alert and targeted accounts"><br><sub><b>4. Failed-logon bursts.</b> The password spray: 7 accounts in 12 ms, with the accounts it targeted.</sub></td>
<td width="50%"><img src="docs/images/soc-commands.png" alt="Searchable suspicious commands table"><br><sub><b>5. Suspicious commands.</b> Searchable, filterable by severity, with the rules each one matched.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/pipeline-overview.png" alt="Data pipeline page: medallion status and bronze numbers"><br><sub><b>Data pipeline.</b> Medallion status, bronze numbers and the SOC event IDs found in the raw logs.</sub></td>
<td width="50%"><img src="docs/images/pipeline-quality.png" alt="Data quality bronze to silver"><br><sub><b>Bronze → silver.</b> Every raw-data issue and its state after the silver models.</sub></td>
</tr>
</table>

## Quick start

Prerequisites: Python 3.11+, Docker (or any PostgreSQL 14+).

```bash
git clone https://github.com/Ali141Abbas/security-telemetry-lakehouse.git
cd security-telemetry-lakehouse
pip install -r requirements.txt
cp .env.example .env                 # then set real passwords (see SECURITY.md)

docker compose up -d                 # local PostgreSQL 16, bound to 127.0.0.1
python -m pipeline.run_all           # download → bronze → silver → gold → 112 tests
make roles                           # once: read-only dashboard role
streamlit run dashboard/app.py       # http://localhost:8501
```

One command rebuilds everything in about 15 seconds and stops at the first failing step:

```text
━━ Summary ━━
  ✓ Download and verify datasets                    0.0s
  ✓ Load bronze                                     5.4s
  ✓ Build silver and gold                           1.6s
  ✓ Data-quality, detection and security tests      6.9s
  bronze.raw_events                      51,320 rows
  silver.stg_events                      51,320 rows
  gold.fct_logons                           103 rows
  gold.fct_process_executions                77 rows
  gold.mart_failed_logon_bursts               1 rows
  gold.mart_suspicious_commands              12 rows

Lakehouse rebuilt in 13.9s
```

Each step also runs on its own (`python -m ingestion.download`, `python -m ingestion.load_bronze`,
`python -m pipeline.run_sql`, `python -m pytest`), and `--from build` reuses bronze.
With `make`: `make db all dashboard`.

**CI.** Every push runs the same pipeline in GitHub Actions against a throwaway PostgreSQL 16, as a
non-superuser like on RDS, with skipped tests counted as failures, plus `pip-audit`. See [SECURITY.md](SECURITY.md#continuous-integration).

`run_sql.py` runs every numbered file under `sql/` in order (`00` setup, `1x` silver, `2x`–`3x` gold), each in its own transaction:

```text
Running 15 SQL files
  ✓ 00_schemas.sql                                    - rows       1 ms
  ✓ bronze/01_raw_tables.sql                          - rows       0 ms
  ✓ silver/10_stg_events.sql                     51,320 rows    1275 ms
  ✓ silver/11_stg_logons.sql                        103 rows       9 ms
  ✓ silver/12_stg_process_creations.sql             129 rows       8 ms
  ✓ silver/13_stg_network_connections.sql           328 rows      10 ms
  ✓ gold/20_dim_hosts.sql                             4 rows      57 ms
  ✓ gold/21_dim_users.sql                            19 rows       3 ms
  ✓ gold/22_dim_techniques.sql                        6 rows       2 ms
  ✓ gold/25_fct_logons.sql                          103 rows       3 ms
  ✓ gold/26_fct_process_executions.sql               77 rows       4 ms
  ✓ gold/30_mart_failed_logon_bursts.sql              1 rows       2 ms
  ✓ gold/31_mart_suspicious_commands.sql             12 rows       5 ms
  ✓ gold/32_mart_technique_summary.sql                6 rows      26 ms
  ✓ gold/33_mart_event_volume.sql                   571 rows     120 ms
Done in 1.5s
```

**Amazon RDS.** The same code runs on RDS; only `.env` changes. The step-by-step guide covers a
free-plan instance reachable only from your IP, verified TLS, encryption at rest, least-privilege roles
and clean-up: [docs/aws-rds.md](docs/aws-rds.md).

## Results

| Metric | Value |
|---|---|
| Events loaded into bronze | **51,320** |
| Attack datasets / ATT&CK techniques | **7 / 6** |
| Bronze load time (COPY, 7 files) | **≈ 4 s** |
| Silver + gold build time (13 models) | **≈ 1.6 s** |
| Full rebuild and every test, one command | **≈ 14 s** |
| Silver rows: logons / process events / connections | **103 / 129 / 328** |
| Gold: hosts / accounts / techniques | **4 / 19 / 6** |
| Gold: logon attempts / process executions (de-duplicated) | **103 / 77** |
| Suspicious commands flagged (critical) | **12 (6)** |
| Failed-logon bursts | **1** password spray, 7 accounts in 12 ms |
| ATT&CK techniques caught by at least one rule | **6 / 6** |
| Malformed lines rejected | **0** |
| Re-load duplicates | **0** (verified by test) |
| Tests passing (loader, runners, 51 data-quality, detection rules, dashboard, security) | **112** |
| CI | rebuilds and tests on every push, plus a weekly dependency audit |

## Data model

The warehouse has 15 tables across three layers (the brief's 14, plus an event-volume mart so the dashboard never reads below gold). Grain (what one row
represents) is decided first.

| Layer | Table | Grain: one row per… | Phase |
|---|---|---|:---:|
| Bronze | `raw_events` | event, exactly as recorded, plus file and load time | ✅ 1 |
| Bronze | `raw_dataset_metadata` | dataset, with its ATT&CK technique and tactics | ✅ 1 |
| Silver | `stg_events` | event, with typed timestamp, event ID, host and channel | ✅ 2 |
| Silver | `stg_logons` | logon attempt (4624, 4625) | ✅ 2 |
| Silver | `stg_process_creations` | process start (4688, Sysmon 1) | ✅ 2 |
| Silver | `stg_network_connections` | connection (Sysmon 3) | ✅ 2 |
| Gold | `dim_hosts`, `dim_users`, `dim_techniques` | host / user account / ATT&CK technique | ✅ 3 |
| Gold | `fct_logons`, `fct_process_executions` | logon attempt / process start, linked to dims | ✅ 3 |
| Gold | `mart_failed_logon_bursts` | source (IP, or host for local logons) and burst window with 5+ failures in 10 minutes | ✅ 4 |
| Gold | `mart_suspicious_commands` | process start matching a known-bad pattern | ✅ 4 |
| Gold | `mart_technique_summary` | technique, with event, host and user counts | ✅ 4 |
| Gold | `mart_event_volume` | technique, host, log source and 5-second bucket of a recording | ✅ 5 |

Field-level details, profiled from the real data: [docs/data-dictionary.md](docs/data-dictionary.md).

## Detections

Two kinds of detection run as plain SQL over the gold layer.

**Failed-logon bursts.** A sliding window counts each source's failures in the
next 10 minutes, then gaps-and-islands merges overlapping windows into one burst:

```sql
count(*) OVER (
    PARTITION BY source_key ORDER BY event_time
    RANGE BETWEEN CURRENT ROW AND '10 minutes'::interval FOLLOWING
) AS failures_next_10m
```

The source is the IP address, falling back to the host for local logons. Many
accounts with one try each is labelled a password spray, and few accounts with
many tries is labelled brute force.

**Suspicious commands.** Nine rules, kept as data in the SQL file, match process
command lines and parent → child lineage:

| Rule | Detects | Severity | ATT&CK |
|---|---|---|---|
| SC01 | Encoded PowerShell (`-enc`) | critical | T1059.001 |
| SC02 | Hidden or non-interactive PowerShell | high | T1059.001 |
| SC03 | File download with bitsadmin, certutil or WebClient | high | T1105 |
| SC04 | LSASS memory dump (comsvcs MiniDump, procdump) | critical | T1003.001 |
| SC05 | Account created with `net user /add` | high | T1136.001 |
| SC06 | Remote process creation with WMIC | high | T1047 |
| SC07 | wscript/cscript running a script file | medium | T1059.005 |
| SC08 | Known offensive tool names | medium | – |
| SC09 | Shell or `net` spawned by `wmiprvse.exe` | high | T1047 |

Every rule has unit tests with commands that must and must not match. Those
tests caught a real bug: in PostgreSQL regular expressions `\b` means
*backspace*, not a word boundary (that's `\y`), so two rules silently matched
nothing until they were fixed.

## What the raw data revealed

Profiling bronze before writing any transformation surfaced real problems that
a naive pipeline would get wrong:

- **Two timestamp fields.** 184 events have no `@timestamp`, only `TimeCreated`.
- **Six spellings of four hosts.** `WORKSTATION5` and `workstation5.theshire.local` are the same machine.
- **Channel casing.** 383 events say `security`, not `Security`, so an exact-match filter silently drops them.

The silver layer fixes each one, and the data-quality tests prove it stays fixed.
The dashboard shows each issue before (bronze) and after (silver).

One more, found while building silver: **the password spray has no source IP.**
All 7 failed logons (4625) are logon type 2 with `IpAddress = "-"`, because the
spray ran locally on WORKSTATION5. A burst detector keyed only on source IP
would miss the attack, so the Phase 4 mart falls back to the host.

Two more, found while building gold:

- **One person, two accounts.** Logons record the DNS domain (`THESHIRE.LOCAL\pgustavo`) while Sysmon and 4688 record the NetBIOS name (`THESHIRE\pgustavo`). Normalising the domain in silver merged 23 accounts into 19 real ones.
- **Every process start counted twice.** 52 starts were logged by both Security 4688 and Sysmon 1. `fct_process_executions` matches them (same host, process ID and image within 10 s) and keeps one row each, so 129 log events become 77 executions. A data-quality check fails if a double count ever comes back.

## Project structure

```text
security-telemetry-lakehouse/
├── config/datasets.yaml      # which OTRF datasets to ingest
├── ingestion/
│   ├── db.py                 # connection from PG* env vars (local or RDS)
│   ├── download.py           # fetch + verify (HTTPS allowlist, SHA-256 pins)
│   └── load_bronze.py        # COPY into bronze, idempotent, audited
├── sql/
│   ├── 00_schemas.sql        # bronze, silver, gold
│   ├── bronze/01_raw_tables.sql
│   ├── silver/10_…13_*.sql   # one CREATE TABLE AS per staging model
│   ├── gold/20_…33_*.sql     # dimensions, facts and marts
│   └── admin/roles.sql       # least-privilege roles (run once by an admin)
├── pipeline/
│   ├── run_sql.py            # runs every numbered .sql file in order
│   └── run_all.py            # one command: download → bronze → build → tests
├── .github/                  # CI workflow (pinned actions, read-only token) + Dependabot
├── tests/
│   ├── test_load_bronze.py   # parsing, idempotency, row counts, audit
│   ├── test_run_sql.py       # file discovery and ordering
│   ├── test_data_quality.py  # 51 SQL checks: nulls, keys, relationships, completeness
│   ├── test_detection_rules.py # must-match / must-not-match cases per rule
│   ├── test_dashboard.py     # gold-only queries, filters, injection-safe search, pages render
│   └── test_security.py      # TLS, checksums, zip bombs, exposure, read-only role
├── dashboard/
│   ├── app.py                # navigation between the two pages
│   ├── views/soc.py          # SOC overview: five views on gold
│   ├── views/pipeline.py     # bronze, silver and data quality
│   └── soc_queries.py        # gold-only, parameterised SQL
├── SECURITY.md               # threat model and controls
├── docs/                     # architecture, roadmap, data dictionary, screenshots
├── docker-compose.yml        # local PostgreSQL 16
└── Makefile                  # shortcuts
```

## Security by design

A security analytics project shouldn't be the weakest system on the network.
Every component was built with that in mind, and the controls are tested, not
just written down. Full threat model: [SECURITY.md](SECURITY.md).

| Layer | Control |
|---|---|
| Ingestion | HTTPS-only host allowlist, SHA-256 pin per dataset, size caps and zip-bomb checks, archives read in memory (no zip-slip) |
| Database | Pipeline role is not a superuser; the dashboard uses a read-only role with a 15 s statement timeout; passwords only in a git-ignored `.env` |
| Network | Remote databases require TLS (`verify-full` on RDS); local Postgres and the dashboard listen on `127.0.0.1` only |
| Dashboard | Every query parameterised, search input escaped, no error details or third-party requests in the browser |
| CI | Read-only token, actions pinned to commit SHAs, per-run passwords, `pip-audit` on every push and weekly |

## What I learned

- **Profile before you transform.** Every bug that mattered (two timestamp
  fields, six spellings of four hosts, DNS vs NetBIOS domains, events logged
  twice) was in the data, not the code. Looking at bronze first saved me from
  shipping wrong numbers.
- **Decide the grain first.** "One row per logon attempt" or "one row per
  process start" settles most modelling arguments before they start, and it's
  what made the 4688/Sysmon double count obvious.
- **Tests find the bugs you don't expect.** Must-not-match test cases exposed
  that `\b` means backspace in PostgreSQL regex. Two rules had matched nothing,
  and the build was green.
- **Detections need context.** The password spray had no source IP because it
  ran locally. A detector keyed only on IP would have missed the one attack in
  the data.
- **Security is a property of every component.** Least privilege, TLS and
  pinned inputs cost little when designed in from the start and a lot when
  bolted on later.

## Built in seven phases

| Phase | Focus | Status |
|:---:|---|:---:|
| 1 | Foundation, bronze layer, loader tests, dashboard shell | ✅ |
| 2 | Silver layer and `run_sql.py` | ✅ |
| 3 | Gold dimensions and facts | ✅ |
| 4 | Detection marts (window functions, suspicious commands) | ✅ |
| 5 | Five-view SOC dashboard on gold, plus security hardening | ✅ |
| 6 | One-command runs, GitHub Actions CI, Amazon RDS guide | ✅ |
| 7 | Showcase: results, lessons learned, final review | ✅ |

Details: [docs/roadmap.md](docs/roadmap.md).

## What's next

Ordered by what each adds:

1. **dbt.** The numbered SQL files become dbt models almost unchanged, and the pytest checks become dbt tests.
2. **Incremental loads.** Load only new files instead of rebuilding everything.
3. **Orchestration.** Schedule `run_all` with Airflow or Dagster.
4. **Data lake.** Keep raw files in Amazon S3 as Parquet, with bronze as an external table.
5. **Streaming.** Replay events through Kafka and detect bursts as they happen.

## Acknowledgements

- Attack telemetry from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) by Roberto Rodriguez and contributors.
- Technique and tactic names from [MITRE ATT&CK®](https://attack.mitre.org).

## License

Designed and built by [Ali Abbas](https://github.com/Ali141Abbas).
Code and documentation © 2026 Ali Abbas, released under the [MIT License](LICENSE):
reuse is welcome, as long as the copyright notice stays with it.
The OTRF datasets and MITRE ATT&CK® names belong to their owners and are not covered (see [NOTICE](NOTICE)).
