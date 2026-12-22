"""Queries for the SOC overview page. They read ONLY the gold schema.

Every function takes the page's two filters: a list of ATT&CK technique IDs and a
list of host IDs. Filters travel as bound parameters; nothing user-chosen is ever
formatted into SQL text. (tests/test_dashboard.py checks both rules.)
"""

from __future__ import annotations

import pandas as pd

from dashboard.queries import query

# Shared WHERE clause for any gold table with technique_id and host_id columns.
FILTER = "technique_id = ANY(%(techniques)s) AND host_id = ANY(%(hosts)s)"


def _p(techniques: list[str], hosts: list[int], **extra) -> dict:
    return {"techniques": list(techniques), "hosts": [int(h) for h in hosts], **extra}


def filter_options() -> tuple[pd.DataFrame, pd.DataFrame]:
    techniques = query(
        "SELECT technique_id, technique_name, primary_tactic FROM gold.dim_techniques ORDER BY technique_id"
    )
    hosts = query(
        "SELECT host_id, host_name, is_domain_controller FROM gold.dim_hosts ORDER BY host_name"
    )
    return techniques, hosts


def headline(techniques: list[str], hosts: list[int]) -> pd.Series:
    return query(
        f"""
        SELECT
          (SELECT coalesce(sum(events), 0)::bigint FROM gold.mart_event_volume WHERE {FILTER})          AS events,
          (SELECT count(DISTINCT host_id) FROM gold.mart_event_volume WHERE {FILTER})           AS hosts,
          (SELECT count(DISTINCT user_id) FROM (
               SELECT user_id FROM gold.fct_logons WHERE {FILTER}
               UNION SELECT user_id FROM gold.fct_process_executions WHERE {FILTER}) u)         AS users,
          (SELECT count(DISTINCT technique_id) FROM gold.mart_event_volume WHERE {FILTER})      AS techniques,
          (SELECT count(*) FROM gold.mart_suspicious_commands WHERE {FILTER})                   AS suspicious,
          (SELECT count(*) FROM gold.mart_suspicious_commands
             WHERE {FILTER} AND severity = 'critical')                                          AS critical,
          (SELECT count(*) FROM gold.mart_failed_logon_bursts WHERE {FILTER})                   AS bursts,
          (SELECT count(*) FROM gold.fct_logons WHERE {FILTER} AND NOT is_success)              AS failed_logons
        """,
        _p(techniques, hosts),
    ).iloc[0]


def event_volume(techniques: list[str], hosts: list[int]) -> pd.DataFrame:
    """Events per 5 s since each recording started, one series per technique."""
    return query(
        f"""
        SELECT v.technique_id, t.technique_name, v.seconds_since_start, sum(v.events)::bigint AS events
        FROM gold.mart_event_volume v
        JOIN gold.dim_techniques t USING (technique_id)
        WHERE {FILTER.replace('technique_id', 'v.technique_id').replace('host_id', 'v.host_id')}
        GROUP BY 1, 2, 3 ORDER BY 1, 3
        """,
        _p(techniques, hosts),
    )


def detection_points(techniques: list[str], hosts: list[int]) -> pd.DataFrame:
    """Suspicious commands placed on the same 'seconds since start' axis as the volume chart."""
    return query(
        f"""
        WITH starts AS (
            SELECT dataset_id, min(bucket_start) AS recording_start
            FROM gold.mart_event_volume GROUP BY dataset_id
        )
        SELECT m.technique_id, m.severity, m.process_name, m.rule_names,
               extract(epoch FROM m.event_time - s.recording_start)::numeric(10, 1) AS seconds_since_start
        FROM gold.mart_suspicious_commands m
        JOIN starts s USING (dataset_id)
        WHERE {FILTER.replace('technique_id', 'm.technique_id').replace('host_id', 'm.host_id')}
        """,
        _p(techniques, hosts),
    )


def techniques_observed(techniques: list[str], hosts: list[int]) -> pd.DataFrame:
    return query(
        f"""
        WITH ev AS (
            SELECT technique_id, sum(events)::bigint AS events, count(DISTINCT host_id) AS hosts
            FROM gold.mart_event_volume WHERE {FILTER} GROUP BY 1
        ),
        sc AS (SELECT technique_id, count(*) AS suspicious FROM gold.mart_suspicious_commands
               WHERE {FILTER} GROUP BY 1),
        fb AS (SELECT technique_id, count(*) AS bursts FROM gold.mart_failed_logon_bursts
               WHERE {FILTER} GROUP BY 1)
        SELECT t.technique_id, t.technique_name, t.primary_tactic, t.tactics, t.attack_url,
               ev.events, ev.hosts,
               coalesce(sc.suspicious, 0) AS suspicious, coalesce(fb.bursts, 0) AS bursts
        FROM ev
        JOIN gold.dim_techniques t USING (technique_id)
        LEFT JOIN sc USING (technique_id)
        LEFT JOIN fb USING (technique_id)
        ORDER BY ev.events DESC
        """,
        _p(techniques, hosts),
    )


def failed_logon_bursts(techniques: list[str], hosts: list[int]) -> pd.DataFrame:
    return query(
        f"""
        SELECT b.burst_id, b.pattern, b.source_type, b.source_key, h.host_name, b.technique_id,
               b.window_start, b.window_end, b.duration_seconds, b.failed_attempts,
               b.peak_failures_10m, b.distinct_users, b.targeted_users, b.followed_by_success
        FROM gold.mart_failed_logon_bursts b
        JOIN gold.dim_hosts h USING (host_id)
        WHERE {FILTER.replace('technique_id', 'b.technique_id').replace('host_id', 'b.host_id')}
        ORDER BY b.window_start
        """,
        _p(techniques, hosts),
    )


def burst_attempts(techniques: list[str], hosts: list[int]) -> pd.DataFrame:
    """Each failed logon inside a burst, with its offset from the burst start."""
    return query(
        f"""
        WITH b AS (SELECT * FROM gold.mart_failed_logon_bursts WHERE {FILTER})
        SELECT b.burst_id,
               round(extract(epoch FROM f.event_time - b.window_start) * 1000)::int AS offset_ms,
               u.account_name, f.logon_type_name,
               CASE f.failure_sub_status
                    WHEN '0xc000006a' THEN 'wrong password'
                    WHEN '0xc0000064' THEN 'no such user'
                    WHEN '0xc0000234' THEN 'account locked'
                    WHEN '0xc0000072' THEN 'account disabled'
                    ELSE coalesce(f.failure_sub_status, f.failure_status) END     AS reason
        FROM b
        JOIN gold.fct_logons f
          ON NOT f.is_success
         AND f.event_time BETWEEN b.window_start AND b.window_end
         AND ((b.source_type = 'host' AND f.host_id = b.host_id AND f.source_ip IS NULL)
              OR (b.source_type = 'ip' AND host(f.source_ip) = b.source_key))
        JOIN gold.dim_users u ON u.user_id = f.user_id
        ORDER BY b.burst_id, f.event_time
        """,
        _p(techniques, hosts),
    )


def suspicious_commands(techniques: list[str], hosts: list[int], search: str = "",
                        severities: list[str] | None = None) -> pd.DataFrame:
    # The search box is user input: it is passed as a bound parameter and used
    # with ILIKE, with %, _ and \ escaped so it matches literally.
    escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return query(
        f"""
        SELECT m.severity, m.severity_rank, m.event_time, h.host_name AS host, u.account_name AS account,
               m.lineage, array_to_string(m.rule_ids, ', ') AS rules, m.rule_names,
               m.technique_id, m.command_line
        FROM gold.mart_suspicious_commands m
        JOIN gold.dim_hosts h USING (host_id)
        JOIN gold.dim_users u USING (user_id)
        WHERE {FILTER.replace('technique_id', 'm.technique_id').replace('host_id', 'm.host_id')}
          AND m.severity = ANY(%(severities)s)
          AND (%(search)s = '' OR concat_ws(' ', m.command_line, h.host_name, u.account_name,
                                            m.lineage, m.rule_names) ILIKE '%%' || %(search)s || '%%')
        ORDER BY m.severity_rank DESC, m.event_time
        """,
        _p(techniques, hosts, search=escaped,
           severities=severities or ["critical", "high", "medium", "low"]),
    )


def technique_host_matrix(techniques: list[str], hosts: list[int]) -> pd.DataFrame:
    return query(
        f"""
        SELECT t.technique_id || ' · ' || t.technique_name AS technique, h.host_name AS host,
               sum(v.events)::bigint AS events
        FROM gold.mart_event_volume v
        JOIN gold.dim_hosts h USING (host_id)
        JOIN gold.dim_techniques t USING (technique_id)
        WHERE {FILTER.replace('technique_id', 'v.technique_id').replace('host_id', 'v.host_id')}
        GROUP BY 1, 2
        """,
        _p(techniques, hosts),
    )


def targeted_accounts(techniques: list[str], hosts: list[int]) -> pd.DataFrame:
    return query(
        f"""
        WITH l AS (
            SELECT user_id, count(*) FILTER (WHERE is_success) AS logons,
                   count(*) FILTER (WHERE NOT is_success) AS failed
            FROM gold.fct_logons WHERE {FILTER} GROUP BY 1
        ),
        p AS (
            SELECT user_id, count(*) AS processes FROM gold.fct_process_executions
            WHERE {FILTER} GROUP BY 1
        ),
        s AS (
            SELECT user_id, count(*) AS flagged FROM gold.mart_suspicious_commands
            WHERE {FILTER} GROUP BY 1
        )
        SELECT u.account_name,
               CASE WHEN u.is_builtin_account THEN 'built-in'
                    WHEN u.is_machine_account THEN 'machine' ELSE 'person' END AS kind,
               coalesce(l.logons, 0) AS logons, coalesce(l.failed, 0) AS failed,
               coalesce(p.processes, 0) AS processes, coalesce(s.flagged, 0) AS flagged
        FROM gold.dim_users u
        LEFT JOIN l USING (user_id) LEFT JOIN p USING (user_id) LEFT JOIN s USING (user_id)
        WHERE coalesce(l.logons, 0) + coalesce(l.failed, 0) + coalesce(p.processes, 0) > 0
        ORDER BY flagged DESC, failed DESC, logons + processes DESC
        """,
        _p(techniques, hosts),
    )
