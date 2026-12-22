# Roadmap: seven phases in one week

The original brief plans five weeks at 10–15 hours a week. This plan compresses
it into seven focused phases. Each phase ends with something that runs, tests
that pass, and small commits.

| # | Phase | Deliverables | Status |
|---|---|---|---|
| 1 | **Foundation and bronze** | Repo scaffold, local Postgres, `download.py`, idempotent `load_bronze.py`, 13 loader tests, Phase 1 dashboard | ✅ Done |
| 2 | **Silver layer** | `run_sql.py` runner; `stg_events`, `stg_logons`, `stg_process_creations`, `stg_network_connections`; null and valid-value checks | ✅ Done |
| 3 | **Gold dimensions and facts** | `dim_hosts`, `dim_users`, `dim_techniques`, `fct_logons`, `fct_process_executions`; unique-key and relationship checks | ✅ Done |
| 4 | **Detection marts** | `mart_failed_logon_bursts` (window functions), `mart_suspicious_commands`, `mart_technique_summary`; 25+ checks passing | ✅ Done |
| 5 | **SOC dashboard** | Five views from the brief reading only gold, one global host and technique filter | ✅ Done |
| 6 | **One command, CI and AWS** | `run_all.py`, GitHub Actions against a throwaway Postgres, Amazon RDS free-tier guide | ✅ Done |
| 7 | **Showcase** | Real numbers, security summary, lessons learned, fresh-clone test | ✅ Done |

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

## Phase 3 checklist

- [x] `dim_hosts`: surrogate `host_id`, display FQDN, domain-controller flag, first/last seen, event and dataset counts
- [x] `dim_users`: one row per account across logons, process creations and network connections; machine and built-in flags; logon and failed-logon counts
- [x] `dim_techniques`: ATT&CK names, primary tactic (earliest in the kill chain), all tactics, sub-techniques, link to attack.mitre.org
- [x] `fct_logons`: one row per logon attempt with foreign keys to all three dimensions
- [x] `fct_process_executions`: one row per process start, Security 4688 and Sysmon 1 de-duplicated, with `seen_by_sysmon` / `seen_by_security` flags
- [x] Silver fix found along the way: DNS vs NetBIOS domains (23 accounts → 19)
- [x] 16 gold checks: unique keys, relationships, completeness, no double counts, own rules (38 data-quality checks total, 54 tests)
- [x] Dashboard: gold goes live with a technique × host matrix and a targeted-accounts table

**Done when:** all gold tables build and pass their checks, and the grain of each can be explained. ✅

### Notes for Phase 4

- The 7 failed logons have no source IP (local spray), so `mart_failed_logon_bursts` keys on source IP when present and on the host otherwise.
- With only 7 failures, the brief's "5+ in 10 minutes" threshold catches the spray exactly once. Worth showing the threshold as a parameter.

## Phase 4 checklist

- [x] `mart_failed_logon_bursts`: sliding 10-minute window function, gaps-and-islands to merge windows, source falls back to host, spray vs brute-force label, "followed by success" flag
- [x] `mart_suspicious_commands`: 9 rules as data (regex + field + severity + ATT&CK hint), one row per flagged execution with all matched rules
- [x] `mart_technique_summary`: events, hosts, users, logons, executions, detections and a `detected` flag per technique
- [x] 11 mart checks, including "known attacks are caught", "routine services are not flagged" and "every technique is detected" (49 data-quality checks total)
- [x] 10 rule unit tests with positive and negative commands. They caught the PostgreSQL `\b` vs `\y` word-boundary bug
- [x] Dashboard: detections section with burst alert, coverage list and severity-sorted command table

**Done when:** all gold tables build and pass their checks. ✅ 75 tests passing.

### Notes for Phase 5

- The dashboard has grown section by section. Phase 5 reorganises it around the brief's five views, reading only gold, with host and technique filters next to the dataset filter.
- The bronze and silver views move to a separate "Pipeline" page so the SOC page stays focused.

## Phase 5 checklist

- [x] Security first: dataset SHA-256 pins, HTTPS host allowlist, download and zip-bomb caps, read-only dashboard role, TLS-only remote connections, localhost-only services, [SECURITY.md](../SECURITY.md) with 21 security tests
- [x] Two-page dashboard: **SOC overview** (gold only) and **Data pipeline** (bronze and silver)
- [x] The brief's five views: headline numbers, events over time, techniques observed, failed-logon bursts, searchable suspicious commands
- [x] Technique and host filters above the views, updating all of them; colours follow the technique, never its rank
- [x] `gold.mart_event_volume` so the timeline reads gold, not silver
- [x] Dashboard tests: SOC queries touch only `gold.*`, never format values into SQL, filters narrow every view, search treats `%` and `_` literally and survives an injection payload, both pages render

**Done when:** a stranger can answer "which hosts and users were targeted, with which techniques, and when?" from one page. ✅ 107 tests passing.

## Phase 6 checklist

- [x] `python -m pipeline.run_all`: download → bronze → silver and gold → tests in one command, stops at the first failure, prints a summary (`--from`, `--skip-tests`)
- [x] GitHub Actions CI on every push and weekly: throwaway PostgreSQL 16, non-superuser pipeline role, least-privilege roles applied, strict mode (a skipped test fails the build), `pip-audit --strict`
- [x] CI hardening: read-only token, actions pinned to commit SHAs, no persisted credentials, per-run masked passwords, Dependabot for pip and actions
- [x] [Amazon RDS guide](aws-rds.md): free-plan instance, your-IP-only security group, `verify-full` TLS, encryption at rest, least-privilege roles, budget alert and clean-up

**Done when:** a fresh clone rebuilds and tests itself with one command, and CI proves it on every push. ✅

## Phase 7 checklist

- [x] Real numbers in the README: events, build times, rows per table, checks passing
- [x] Security by design, lessons learned and next steps sections
- [x] Fresh-clone test: a new database built from the README instructions alone
- [x] Final security review of the whole repository

**Done when:** a stranger could run it from the README alone. ✅
