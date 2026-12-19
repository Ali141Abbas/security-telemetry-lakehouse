# Roadmap: seven phases in one week

The original brief plans five weeks at 10–15 hours a week. This plan compresses
it into seven focused phases. Each phase ends with something that runs, tests
that pass, and small commits.

| # | Phase | Deliverables | Status |
|---|---|---|---|
| 1 | **Foundation and bronze** | Repo scaffold, local Postgres, `download.py`, idempotent `load_bronze.py`, 13 loader tests, Phase 1 dashboard | ✅ Done |
| 2 | **Silver layer** | `run_sql.py` runner; `stg_events`, `stg_logons`, `stg_process_creations`, `stg_network_connections`; null and valid-value checks | ✅ Done |
| 3 | **Gold dimensions and facts** | `dim_hosts`, `dim_users`, `dim_techniques`, `fct_logons`, `fct_process_executions`; unique-key and relationship checks | ⏳ Next |
| 4 | **Detection marts** | `mart_failed_logon_bursts` (window functions), `mart_suspicious_commands`, `mart_technique_summary`; 25+ checks passing | ○ |
| 5 | **SOC dashboard** | Five views from the brief reading only gold, one global host and technique filter | ○ |
| 6 | **One command, CI and AWS** | `run_all.py`, GitHub Actions against a throwaway Postgres, Amazon RDS free-tier guide | ○ |
| 7 | **Showcase** | Final screenshots, real numbers, resume bullet, interview prep, write-up | ○ |

## Phase 1 checklist

- [x] Local PostgreSQL 16 via `docker compose` (mirrors RDS)
- [x] Pick 7 OTRF datasets covering logons, failed logons, process creation, account creation and network events
- [x] `ingestion/download.py`: fetch metadata and host archives, skip what is cached
- [x] Profile the data: list event IDs, channels and field names (see `docs/data-dictionary.md`)
- [x] `sql/00_schemas.sql` and `sql/bronze/01_raw_tables.sql`
- [x] `ingestion/load_bronze.py`: COPY-based, idempotent, audited
- [x] Tests: malformed lines, blank lines, NUL bytes, row counts, double loads, audit rows
- [x] Dashboard: bronze explorer with pipeline status and data-quality findings

**Done when:** `bronze.raw_events` can be queried from Python and from a SQL client. ✅

## Phase 2 checklist

- [x] `pipeline/run_sql.py`: discover numbered `.sql` files, run each in its own transaction, report rows and timing; `--layer` and `--list` flags
- [x] `stg_events`: one typed `event_time`, short lower-case `host`, lower-case `channel`, `log_source` family
- [x] `stg_logons`: success flag, user key, logon type and name, source IP as `inet` (`-` becomes NULL), failure status
- [x] `stg_process_creations`: Security 4688 and Sysmon 1 unified into one shape (hex process IDs converted)
- [x] `stg_network_connections`: typed IPs and ports, direction, internal vs external destination
- [x] 22 data-quality checks, at least 3 per silver table
- [x] Dashboard: silver goes live, before/after quality panel, logon and process previews

**Done when:** `python -m pipeline.run_sql` rebuilds silver from scratch and every silver table has at least two checks. ✅

### Notes for Phase 3

- A process start is often logged twice, once by Security 4688 and once by Sysmon 1. `fct_process_executions` must pick one grain (Sysmon preferred, 4688 when Sysmon is missing) or it double-counts.
- 6 Sysmon 1 events have no `ProcessId` in the source, so `process_id` stays nullable.
