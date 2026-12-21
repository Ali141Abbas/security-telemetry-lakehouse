"""SQL used by the dashboard.

Phase 1 reads bronze directly so the raw data can be explored. From Phase 5 the
dashboard reads only gold tables, as the medallion pattern intends.
"""

from __future__ import annotations

import pandas as pd

from ingestion.db import connect

# Bronze payloads use different time fields depending on the dataset.
EVENT_TIME = (
    "coalesce((payload->>'@timestamp')::timestamptz, "
    "(payload->>'TimeCreated')::timestamp AT TIME ZONE 'UTC')"
)


def query(sql: str, params: dict | None = None) -> pd.DataFrame:
    """Run a parameterised, read-only query. User input only ever travels as params."""
    with connect("dashboard") as conn, conn.cursor() as cur:
        cur.execute(sql, params or {})
        cols = [c.name for c in cur.description]
        return pd.DataFrame(cur.fetchall(), columns=cols)


def datasets() -> pd.DataFrame:
    return query(
        """
        SELECT m.dataset_id, m.title, m.description, m.technique_id, m.sub_technique, m.tactics,
               count(e.raw_event_id) AS events
        FROM bronze.raw_dataset_metadata m
        LEFT JOIN bronze.raw_events e USING (dataset_id)
        WHERE m.dataset_id NOT LIKE 'TEST-%%'
        GROUP BY 1, 2, 3, 4, 5, 6
        ORDER BY events DESC
        """
    )


def headline(ids: list[str]) -> pd.Series:
    return query(
        f"""
        SELECT count(*)                                              AS events,
               count(DISTINCT dataset_id)                            AS datasets,
               count(DISTINCT lower(split_part(payload->>'Hostname', '.', 1))) AS hosts,
               count(DISTINCT payload->>'EventID')                   AS event_ids,
               count(DISTINCT lower(payload->>'Channel'))            AS channels,
               min({EVENT_TIME})                                     AS first_seen,
               max({EVENT_TIME})                                     AS last_seen
        FROM bronze.raw_events WHERE dataset_id = ANY(%(ids)s)
        """,
        {"ids": ids},
    ).iloc[0]


def load_stats(ids: list[str]) -> pd.DataFrame:
    return query(
        """
        SELECT DISTINCT ON (source_file) dataset_id, source_file, rows_read, rows_loaded,
               rows_rejected, duration_ms, loaded_at
        FROM bronze.load_audit WHERE dataset_id = ANY(%(ids)s)
        ORDER BY source_file, load_id DESC
        """,
        {"ids": ids},
    )


def soc_event_counts(ids: list[str]) -> pd.DataFrame:
    return query(
        """
        SELECT CASE WHEN payload->>'Channel' ILIKE '%%sysmon%%' THEN 'sysmon'
                    WHEN lower(payload->>'Channel') = 'security' THEN 'security' END AS family,
               (payload->>'EventID')::int AS event_id, count(*) AS events
        FROM bronze.raw_events
        WHERE dataset_id = ANY(%(ids)s)
          AND (payload->>'EventID') IN ('4624','4625','4688','4720','1','3')
        GROUP BY 1, 2
        """,
        {"ids": ids},
    )


def channels(ids: list[str]) -> pd.DataFrame:
    return query(
        """
        SELECT coalesce(payload->>'Channel', '(missing)') AS channel, count(*) AS events
        FROM bronze.raw_events WHERE dataset_id = ANY(%(ids)s)
        GROUP BY 1 ORDER BY 2 DESC
        """,
        {"ids": ids},
    )


def activity(ids: list[str], bucket_seconds: int = 5) -> pd.DataFrame:
    """Event counts per dataset in N-second buckets since that recording started."""
    return query(
        f"""
        WITH t AS (
            SELECT dataset_id, {EVENT_TIME} AS ts FROM bronze.raw_events
            WHERE dataset_id = ANY(%(ids)s)
        ), rel AS (
            SELECT dataset_id, ts - min(ts) OVER (PARTITION BY dataset_id) AS since_start
            FROM t WHERE ts IS NOT NULL
        )
        SELECT dataset_id,
               (floor(extract(epoch FROM since_start) / %(b)s) * %(b)s)::int AS second,
               count(*) AS events
        FROM rel
        GROUP BY 1, 2 ORDER BY 1, 2
        """,
        {"ids": ids, "b": bucket_seconds},
    )


def quality_findings(ids: list[str]) -> pd.Series:
    """Raw-data issues that the silver layer has to fix."""
    return query(
        """
        SELECT
          count(*) FILTER (WHERE NOT payload ? '@timestamp')                        AS missing_ts,
          count(*) FILTER (WHERE NOT payload ? '@timestamp' AND payload ? 'TimeCreated') AS ts_fallback,
          count(*) FILTER (WHERE payload->>'Channel' = 'security')                  AS lower_channel,
          count(*) FILTER (WHERE payload->>'Hostname' IS NULL)                      AS missing_host,
          count(DISTINCT payload->>'Hostname')                                      AS host_spellings,
          count(DISTINCT lower(split_part(payload->>'Hostname', '.', 1)))           AS hosts
        FROM bronze.raw_events WHERE dataset_id = ANY(%(ids)s)
        """,
        {"ids": ids},
    ).iloc[0]


def sample_events(ids: list[str], event_id: int | None, limit: int = 200) -> pd.DataFrame:
    return query(
        f"""
        SELECT {EVENT_TIME} AS event_time, dataset_id,
               payload->>'Hostname' AS hostname, payload->>'Channel' AS channel,
               (payload->>'EventID')::int AS event_id,
               coalesce(payload->>'CommandLine', payload->>'TargetUserName', payload->>'DestinationIp') AS detail,
               payload
        FROM bronze.raw_events
        WHERE dataset_id = ANY(%(ids)s)
          AND (%(eid)s::int IS NULL OR (payload->>'EventID')::int = %(eid)s::int)
        ORDER BY event_time NULLS LAST
        LIMIT %(limit)s
        """,
        {"ids": ids, "eid": event_id, "limit": limit},
    )


# --------------------------------------------------------------------------- silver
def silver_ready() -> bool:
    return bool(query("SELECT to_regclass('silver.stg_network_connections') IS NOT NULL AS ok").ok.iloc[0])


def silver_status(ids: list[str]) -> pd.Series:
    """Row counts per silver table plus the same quality measures as bronze, after the fixes."""
    return query(
        """
        SELECT
          (SELECT count(*) FROM silver.stg_events WHERE dataset_id = ANY(%(ids)s))              AS stg_events,
          (SELECT count(*) FROM silver.stg_logons WHERE dataset_id = ANY(%(ids)s))              AS stg_logons,
          (SELECT count(*) FROM silver.stg_process_creations WHERE dataset_id = ANY(%(ids)s))   AS stg_process_creations,
          (SELECT count(*) FROM silver.stg_network_connections WHERE dataset_id = ANY(%(ids)s)) AS stg_network_connections,
          (SELECT count(*) FROM silver.stg_events
             WHERE dataset_id = ANY(%(ids)s) AND event_time IS NULL)                            AS null_time,
          (SELECT count(DISTINCT host) FROM silver.stg_events WHERE dataset_id = ANY(%(ids)s))  AS host_spellings,
          (SELECT count(*) FROM silver.stg_events
             WHERE dataset_id = ANY(%(ids)s) AND channel <> lower(channel))                     AS mixed_case
        """,
        {"ids": ids},
    ).iloc[0]


def logon_outcomes(ids: list[str]) -> pd.DataFrame:
    return query(
        """
        SELECT logon_type_name || ' (' || logon_type || ')' AS logon_type,
               CASE WHEN is_success THEN 'Success' ELSE 'Failure' END AS outcome,
               count(*) AS attempts
        FROM silver.stg_logons WHERE dataset_id = ANY(%(ids)s)
        GROUP BY 1, 2 ORDER BY 3
        """,
        {"ids": ids},
    )


def top_processes(ids: list[str], limit: int = 10) -> pd.DataFrame:
    return query(
        """
        SELECT process_name, count(*) AS starts, count(DISTINCT host) AS hosts
        FROM silver.stg_process_creations WHERE dataset_id = ANY(%(ids)s)
        GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT %(limit)s
        """,
        {"ids": ids, "limit": limit},
    )


# --------------------------------------------------------------------------- gold
def gold_ready() -> bool:
    return bool(query("SELECT to_regclass('gold.fct_process_executions') IS NOT NULL AS ok").ok.iloc[0])


def gold_status(ids: list[str]) -> pd.Series:
    return query(
        """
        SELECT
          (SELECT count(*) FROM gold.dim_hosts)                                              AS dim_hosts,
          (SELECT count(*) FROM gold.dim_users)                                              AS dim_users,
          (SELECT count(*) FROM gold.dim_techniques)                                         AS dim_techniques,
          (SELECT count(*) FROM gold.fct_logons WHERE dataset_id = ANY(%(ids)s))             AS fct_logons,
          (SELECT count(*) FROM gold.fct_process_executions WHERE dataset_id = ANY(%(ids)s)) AS fct_process_executions,
          (SELECT count(*) FROM silver.stg_process_creations WHERE dataset_id = ANY(%(ids)s)) AS process_events,
          (SELECT count(*) FROM gold.fct_process_executions
             WHERE dataset_id = ANY(%(ids)s) AND seen_by_sysmon AND seen_by_security)        AS seen_by_both
        """,
        {"ids": ids},
    ).iloc[0]


def technique_host_matrix(ids: list[str]) -> pd.DataFrame:
    """Logons + process executions per technique and host, from the gold star schema."""
    return query(
        """
        WITH facts AS (
            SELECT host_id, technique_id FROM gold.fct_logons WHERE dataset_id = ANY(%(ids)s)
            UNION ALL
            SELECT host_id, technique_id FROM gold.fct_process_executions WHERE dataset_id = ANY(%(ids)s)
        )
        SELECT t.technique_id || ' · ' || t.technique_name AS technique, h.host_name AS host, count(*) AS events
        FROM facts f
        JOIN gold.dim_hosts h USING (host_id)
        JOIN gold.dim_techniques t USING (technique_id)
        GROUP BY 1, 2
        """,
        {"ids": ids},
    )


def targeted_accounts(ids: list[str]) -> pd.DataFrame:
    return query(
        """
        SELECT * FROM (
        SELECT u.account_name,
               CASE WHEN u.is_builtin_account THEN 'built-in'
                    WHEN u.is_machine_account THEN 'machine' ELSE 'person' END       AS kind,
               count(l.logon_id) FILTER (WHERE l.is_success)                         AS logons,
               count(l.logon_id) FILTER (WHERE NOT l.is_success)                     AS failed,
               (SELECT count(*) FROM gold.fct_process_executions p
                 WHERE p.user_id = u.user_id AND p.dataset_id = ANY(%(ids)s))        AS processes,
               count(DISTINCT l.host_id)                                             AS hosts
        FROM gold.dim_users u
        LEFT JOIN gold.fct_logons l ON l.user_id = u.user_id AND l.dataset_id = ANY(%(ids)s)
        GROUP BY u.user_id, u.account_name, u.is_builtin_account, u.is_machine_account
        HAVING count(l.logon_id) > 0
            OR EXISTS (SELECT 1 FROM gold.fct_process_executions p
                        WHERE p.user_id = u.user_id AND p.dataset_id = ANY(%(ids)s))
        ) a
        ORDER BY failed DESC, logons + processes DESC
        """,
        {"ids": ids},
    )


# --------------------------------------------------------------------------- detections
def marts_ready() -> bool:
    return bool(query("SELECT to_regclass('gold.mart_technique_summary') IS NOT NULL AS ok").ok.iloc[0])


def failed_logon_bursts(ids: list[str]) -> pd.DataFrame:
    return query(
        """
        SELECT b.burst_id, b.pattern, b.source_type, b.source_key, h.host_name, b.technique_id,
               b.window_start, b.window_end, b.duration_seconds, b.failed_attempts,
               b.peak_failures_10m, b.distinct_users, b.targeted_users, b.followed_by_success
        FROM gold.mart_failed_logon_bursts b
        JOIN gold.dim_hosts h USING (host_id)
        WHERE b.technique_id IN (SELECT technique_id FROM bronze.raw_dataset_metadata
                                 WHERE dataset_id = ANY(%(ids)s))
        ORDER BY b.window_start
        """,
        {"ids": ids},
    )


def suspicious_commands(ids: list[str]) -> pd.DataFrame:
    return query(
        """
        SELECT m.severity, m.severity_rank, m.event_time, h.host_name AS host, u.account_name AS account,
               m.lineage, m.rule_names, array_to_string(m.rule_ids, ', ') AS rules,
               m.technique_id, m.command_line
        FROM gold.mart_suspicious_commands m
        JOIN gold.dim_hosts h USING (host_id)
        JOIN gold.dim_users u USING (user_id)
        WHERE m.dataset_id = ANY(%(ids)s)
        ORDER BY m.severity_rank DESC, m.event_time
        """,
        {"ids": ids},
    )


def technique_summary(ids: list[str]) -> pd.DataFrame:
    return query(
        """
        SELECT * FROM gold.mart_technique_summary
        WHERE technique_id IN (SELECT technique_id FROM bronze.raw_dataset_metadata
                               WHERE dataset_id = ANY(%(ids)s))
        ORDER BY total_events DESC
        """,
        {"ids": ids},
    )
