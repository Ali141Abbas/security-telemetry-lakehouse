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

## What bronze revealed (fixed in silver, Phase 2)

These were found by profiling the real data, not assumed. The dashboard measures
them live.

| Finding | Evidence | Silver fix |
|---|---|---|
| Two timestamp fields | 184 events (the LSASS dataset) have no `@timestamp`, only `TimeCreated` | `coalesce` both into one `event_time timestamptz` |
| Inconsistent host names | 6 spellings for 4 hosts, e.g. `WORKSTATION5` vs `workstation5.theshire.local` | lower-case, strip the domain |
| Channel casing | 383 events use `security` instead of `Security` | normalise to a lower-case `channel` |
| Event IDs as numbers *and* strings | `EventID` is an integer in JSON, read as text from `jsonb` | cast once to `integer` |

## Where it runs

The same code runs against a local Docker Postgres or a free-tier Amazon RDS
instance: `ingestion/db.py` reads standard `PG*` environment variables from `.env`.
The RDS setup guide lands in Phase 6.
