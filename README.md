<div align="center">

# 🛡️ Security Telemetry Lakehouse

**Raw Windows attack logs → clean, tested tables → answers for the SOC.**

*Which hosts and users were targeted, what techniques were used, and when?*

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![AWS RDS](https://img.shields.io/badge/AWS-RDS-FF9900?logo=amazonaws&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-dashboard-FF4B4B?logo=streamlit&logoColor=white)
![pytest](https://img.shields.io/badge/tests-13%20passing-0aac23?logo=pytest&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-c0392b)

<img src="docs/images/dashboard-overview.png" alt="SOC dashboard overview" width="100%">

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
| **Quality** | pytest for the loader plus SQL data-quality checks (target: 25+) |
| **Dashboard** | Streamlit + Plotly, dark SOC theme with a colorblind-safe palette |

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

## Screenshots

<table>
<tr>
<td width="50%"><img src="docs/images/dashboard-activity.png" alt="Events per technique and attack activity heatmap"><br><sub><b>Attack activity.</b> Events per ATT&CK-labelled dataset, log channel mix, and a heatmap showing when each attack burst happened.</sub></td>
<td width="50%"><img src="docs/images/dashboard-quality.png" alt="Data-quality findings and raw event explorer"><br><sub><b>Data quality, measured live.</b> Issues found in the raw data that the silver layer fixes, plus a raw event explorer.</sub></td>
</tr>
<tr>
<td colspan="2"><img src="docs/images/dashboard-catalog.png" alt="Dataset catalog"><br><sub><b>Dataset catalog.</b> Each recording, its technique, tactics and event count.</sub></td>
</tr>
</table>

## Quick start

Prerequisites: Python 3.11+, Docker (or any PostgreSQL 14+).

```bash
git clone https://github.com/<you>/security-telemetry-lakehouse.git
cd security-telemetry-lakehouse
pip install -r requirements.txt
cp .env.example .env                 # defaults match docker-compose.yml

docker compose up -d                 # local PostgreSQL 16
python -m ingestion.download         # ~4 MB of zipped logs from OTRF
python -m ingestion.load_bronze      # 51,320 events into bronze in ~4 s
python -m pytest -v                  # 13 tests
streamlit run dashboard/app.py       # http://localhost:8501
```

Or with `make`: `make db all dashboard`.

To use **Amazon RDS** instead, point `PGHOST` at your instance endpoint and set
`PGSSLMODE=require` in `.env`. Nothing else changes.

## Results so far

| Metric | Value |
|---|---|
| Events loaded into bronze | **51,320** |
| Attack datasets / ATT&CK techniques | **7 / 6** |
| Bronze load time (COPY, 7 files) | **≈ 4 s** |
| Malformed lines rejected | **0** |
| Re-load duplicates | **0** (verified by test) |
| Tests passing | **13** |

## Data model

The warehouse has 14 tables across three layers. Grain (what one row
represents) is decided first.

| Layer | Table | Grain: one row per… | Phase |
|---|---|---|:---:|
| Bronze | `raw_events` | event, exactly as recorded, plus file and load time | ✅ 1 |
| Bronze | `raw_dataset_metadata` | dataset, with its ATT&CK technique and tactics | ✅ 1 |
| Silver | `stg_events` | event, with typed timestamp, event ID, host and channel | 2 |
| Silver | `stg_logons` | logon attempt (4624, 4625) | 2 |
| Silver | `stg_process_creations` | process start (4688, Sysmon 1) | 2 |
| Silver | `stg_network_connections` | connection (Sysmon 3) | 2 |
| Gold | `dim_hosts`, `dim_users`, `dim_techniques` | host / user account / ATT&CK technique | 3 |
| Gold | `fct_logons`, `fct_process_executions` | logon attempt / process start, linked to dims | 3 |
| Gold | `mart_failed_logon_bursts` | source IP and 10-minute window with 5+ failures | 4 |
| Gold | `mart_suspicious_commands` | process start matching a known-bad pattern | 4 |
| Gold | `mart_technique_summary` | technique, with event, host and user counts | 4 |

Field-level details, profiled from the real data: [docs/data-dictionary.md](docs/data-dictionary.md).

## What the raw data revealed

Profiling bronze before writing any transformation surfaced real problems that
a naive pipeline would get wrong:

- **Two timestamp fields.** 184 events have no `@timestamp`, only `TimeCreated`.
- **Six spellings of four hosts.** `WORKSTATION5` and `workstation5.theshire.local` are the same machine.
- **Channel casing.** 383 events say `security`, not `Security`, so an exact-match filter silently drops them.

The silver layer fixes each one, and the data-quality tests prove it stays fixed.

## Project structure

```text
security-telemetry-lakehouse/
├── config/datasets.yaml      # which OTRF datasets to ingest
├── ingestion/
│   ├── db.py                 # connection from PG* env vars (local or RDS)
│   ├── download.py           # fetch metadata + zipped logs, skip cached
│   └── load_bronze.py        # COPY into bronze, idempotent, audited
├── sql/
│   ├── 00_schemas.sql        # bronze, silver, gold
│   └── bronze/01_raw_tables.sql
├── tests/test_load_bronze.py # parsing, idempotency, row counts, audit
├── dashboard/                # Streamlit app, theme, queries
├── docs/                     # architecture, roadmap, data dictionary, screenshots
├── docker-compose.yml        # local PostgreSQL 16
└── Makefile                  # shortcuts
```

## Roadmap

| Phase | Focus | Status |
|:---:|---|:---:|
| 1 | Foundation, bronze layer, loader tests, dashboard shell | ✅ |
| 2 | Silver layer and `run_sql.py` | ⏳ |
| 3 | Gold dimensions and facts | ○ |
| 4 | Detection marts (window functions, suspicious commands) | ○ |
| 5 | Five-view SOC dashboard on gold | ○ |
| 6 | One-command runs, GitHub Actions CI, Amazon RDS | ○ |
| 7 | Final polish and write-up | ○ |

Details: [docs/roadmap.md](docs/roadmap.md).

## Acknowledgements

- Attack telemetry from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) by Roberto Rodriguez and contributors.
- Technique and tactic names from [MITRE ATT&CK®](https://attack.mitre.org).
