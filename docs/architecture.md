# Architecture

The lakehouse follows the **medallion pattern**: raw data lands untouched in
**bronze**, is cleaned and typed in **silver**, and is modeled for analysis in
**gold**. Every downstream consumer (the dashboard now; an API and an AI agent
later) reads only gold.

```mermaid
flowchart LR
    subgraph SRC["Source"]
        OTRF["OTRF Security-Datasets<br/><small>zipped JSON logs + ATT&CK metadata</small>"]
    end

    subgraph ING["Ingestion · Python"]
        DL["download.py<br/><small>idempotent fetch</small>"]
        LB["load_bronze.py<br/><small>COPY · per-file transaction</small>"]
    end

    subgraph PG["PostgreSQL · local Docker or Amazon RDS"]
        direction LR
        B[("bronze<br/><small>raw_events<br/>raw_dataset_metadata<br/>load_audit</small>")]
        S[("silver<br/><small>stg_events · stg_logons<br/>stg_process_creations<br/>stg_network_connections</small>")]
        G[("gold<br/><small>dim_hosts · dim_users · dim_techniques<br/>fct_logons · fct_process_executions<br/>mart_* detections</small>")]
        B -- "SQL · run_sql.py" --> S -- "SQL · run_sql.py" --> G
    end

    subgraph OUT["Consumers"]
        DASH["Streamlit SOC dashboard"]
        API["Project 2 · API"]
        AGENT["Project 3 · AI agent"]
    end

    OTRF --> DL --> LB --> B
    G --> DASH
    G -.-> API
    G -.-> AGENT
    T{{"pytest<br/>loader + data-quality checks"}} -.- B
    T -.- S
    T -.- G

    classDef bronze fill:#3b2a1a,stroke:#c98a4b,color:#f3e2cf
    classDef silver fill:#252b36,stroke:#b8c2d3,color:#e6e9ef
    classDef gold fill:#3a3014,stroke:#e3b341,color:#fbefc7
    class B bronze
    class S silver
    class G gold
```

## Why three layers?

| Layer | Rule | Why it matters |
|---|---|---|
| **Bronze** | Store every event exactly as recorded, plus where and when it was loaded | If a transformation has a bug, everything downstream can be rebuilt from bronze without re-downloading |
| **Silver** | One cleaned, typed row per event or per domain object (logon, process, connection) | Fixes the source's inconsistencies once, so gold logic stays simple |
| **Gold** | Star schema (dimensions + facts) plus detection marts | Fast, understandable tables for analysts, dashboards and APIs |

## Bronze design decisions (Phase 1)

**Natural key, not hope.** `bronze.raw_events` has `UNIQUE (source_file, line_number)`.
A file can never be loaded twice into the same rows.

**Replace per file, in one transaction.** `load_file()` deletes a file's rows and
re-inserts them inside a single transaction. Re-running the loader is safe, and a
crash mid-load leaves the previous good copy in place.

**COPY instead of INSERT.** Rows stream through PostgreSQL's `COPY` protocol:
51,320 events load in about 4 seconds on a laptop-class machine.

**Never crash on bad input.** Blank lines are ignored, malformed JSON is counted
as rejected, and the counts land in `bronze.load_audit` for every load.

**`jsonb` payloads.** Each event's fields vary by event type (a logon has
`TargetUserName` and `LogonType`; a Sysmon network event has `DestinationIp`).
Storing the whole payload as `jsonb` keeps bronze schema-free, while silver
pulls out typed columns. The only change made to the payload is removing NUL
characters, which `jsonb` cannot store.

## What bronze revealed, and how silver fixes it (Phase 2)

These were found by profiling the real data, not assumed. The dashboard measures
them live.

| Finding | Evidence | Silver fix |
|---|---|---|
| Two timestamp fields | 184 events (the LSASS dataset) have no `@timestamp`, only `TimeCreated` | `coalesce` both into one `event_time timestamptz` |
| Inconsistent host names | 6 spellings for 4 hosts, e.g. `WORKSTATION5` vs `workstation5.theshire.local` | lower-case, strip the domain |
| Channel casing | 383 events use `security` instead of `Security` | normalise to a lower-case `channel` |
| Event IDs as numbers *and* strings | `EventID` is an integer in JSON, read as text from `jsonb` | cast once to `integer` |
| Two logs for one process start | Security 4688 and Sysmon 1 both record most process starts, with different field names and hex vs decimal IDs | `stg_process_creations` unifies the shape; gold picks one row per start |
| No source IP on local logons | `IpAddress = "-"` on all 7 failed logons | stored as NULL `inet`; detection falls back to host |

## Silver design decisions

**One file per table, `CREATE TABLE AS SELECT`.** Each model drops and rebuilds its
table, so a run is always a clean rebuild from bronze. The files are already
shaped like dbt models.

**Number = run order.** `run_sql.py` sorts by the numeric prefix across folders,
so dependencies are explicit in the file name.

**One transaction per file.** A broken model stops the run and leaves every
earlier table intact.

**Typed columns.** IPs are `inet` (so `<<= '10.0.0.0/8'` works for internal
vs external), times are `timestamptz`, and IDs are integers.

## Gold design decisions (Phase 3)

**Star schema.** Two facts (`fct_logons`, `fct_process_executions`) share three
dimensions (`dim_hosts`, `dim_users`, `dim_techniques`). Every fact row has a
foreign key to each, enforced by PostgreSQL and re-checked by tests.

**Grain first.**

| Table | One row per… |
|---|---|
| `dim_hosts` | host (short lower-case name) |
| `dim_users` | account, `domain\user`, NetBIOS domain |
| `dim_techniques` | ATT&CK technique (sub-techniques listed on the row) |
| `fct_logons` | logon attempt (4624 or 4625) |
| `fct_process_executions` | process start, whichever log(s) recorded it |

**Surrogate keys for hosts and users, natural key for techniques.** `host_id` and
`user_id` are small integers, so facts stay narrow and names can change. ATT&CK
IDs like `T1003` are already stable, public identifiers.

**De-duplicate across log sources.** Security 4688 and Sysmon 1 describe the same
process start. They are matched on host, process ID (4688's hex `0x988` = Sysmon's
`2440`) and image within 10 seconds; the Sysmon row is kept because it has the
parent command line and hashes. Without this, every process count is about 1.7×
too high.

**Technique labels come from the dataset.** OTRF labels a whole recording with
one technique, so every event in it, including background noise, inherits that
label. That's honest for "which techniques were simulated against which hosts",
but it isn't per-event detection. The Phase 4 marts add rule-based detection on top.

## Detection design decisions (Phase 4)

**Detections are SQL tables, not dashboard code.** The marts are built and tested
like any other model, so an API or an AI agent gets exactly the same answers.

**Window functions over self-joins.** `count(*) OVER (... RANGE BETWEEN CURRENT
ROW AND '10 minutes' FOLLOWING)` counts every failure's next 10 minutes in one
pass. A self-join would be quadratic.

**Gaps-and-islands.** A long attack produces many overlapping windows. A running
`sum()` of "gap ≥ 10 minutes" flags gives each burst one ID, so the mart has one
row per attack, not dozens.

**Rules as data.** Each rule is a row of `(id, name, severity, ATT&CK hint, field,
regex)`. Adding a detection is a one-line change with tests next to it.

**Test both directions.** Each rule has commands it must match and benign ones it
must not. Real data alone would never have shown the `\b` bug, because the
encoded-PowerShell rule still matched through another alternative.

## Dashboard design decisions (Phase 5)

**The SOC page reads gold only.** Its queries live in `dashboard/soc_queries.py`, and a
test fails if any of them mentions `bronze.` or `silver.`. That's why
`mart_event_volume` exists: the timeline needs every event, and gold had none at
event level.

**Filters are parameters, never SQL text.** Technique and host choices travel as
`= ANY(%(…)s)` arrays. The search box is bound with `ILIKE`, with `%`, `_` and `\`
escaped, so it matches literally. A test sends `'; DROP TABLE …` through it.

**Read-only by construction.** The dashboard connects as `lakehouse_dashboard`
(SELECT only, read-only sessions, 15 s timeout) and also marks every session
read-only in code.

**Recordings aligned to their start.** The seven recordings were captured weeks
apart and last 1–3 minutes each, so an absolute time axis would be almost all
empty space. Aligning each to its own start makes the bursts comparable.

## Where it runs

The same code runs against a local Docker Postgres or a free-tier Amazon RDS
instance: `ingestion/db.py` reads standard `PG*` environment variables from `.env`.
The RDS setup guide lands in Phase 6.
