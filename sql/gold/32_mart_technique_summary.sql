-- gold.mart_technique_summary
-- Grain: one row per ATT&CK technique, with event, host and user counts plus
--        what the detections found. Feeds the dashboard's technique views.
DROP TABLE IF EXISTS gold.mart_technique_summary CASCADE;

CREATE TABLE gold.mart_technique_summary AS
WITH events AS (
    SELECT m.technique_id,
           count(*)                              AS total_events,
           count(DISTINCT e.host)                AS hosts_with_events,
           min(e.event_time)                     AS first_seen,
           max(e.event_time)                     AS last_seen
    FROM silver.stg_events e
    JOIN bronze.raw_dataset_metadata m USING (dataset_id)
    GROUP BY m.technique_id
),
logons AS (
    SELECT technique_id,
           count(*)                                  AS logon_attempts,
           count(*) FILTER (WHERE NOT is_success)    AS failed_logons
    FROM gold.fct_logons GROUP BY technique_id
),
executions AS (
    SELECT technique_id, count(*) AS process_executions FROM gold.fct_process_executions GROUP BY technique_id
),
actors AS (  -- distinct hosts and users touched by any fact
    SELECT technique_id, count(DISTINCT host_id) AS hosts, count(DISTINCT user_id) AS users
    FROM (
        SELECT technique_id, host_id, user_id FROM gold.fct_logons
        UNION ALL
        SELECT technique_id, host_id, user_id FROM gold.fct_process_executions
    ) f
    GROUP BY technique_id
),
suspicious AS (
    SELECT technique_id,
           count(*)                                     AS suspicious_commands,
           count(*) FILTER (WHERE severity = 'critical') AS critical_commands
    FROM gold.mart_suspicious_commands GROUP BY technique_id
),
bursts AS (
    SELECT technique_id, count(*) AS failed_logon_bursts FROM gold.mart_failed_logon_bursts GROUP BY technique_id
)
SELECT
    t.technique_id,
    t.technique_name,
    t.primary_tactic,
    t.tactics,
    coalesce(e.total_events, 0)            AS total_events,
    coalesce(a.hosts, 0)                   AS hosts,
    coalesce(a.users, 0)                   AS users,
    coalesce(l.logon_attempts, 0)          AS logon_attempts,
    coalesce(l.failed_logons, 0)           AS failed_logons,
    coalesce(x.process_executions, 0)      AS process_executions,
    coalesce(s.suspicious_commands, 0)     AS suspicious_commands,
    coalesce(s.critical_commands, 0)       AS critical_commands,
    coalesce(b.failed_logon_bursts, 0)     AS failed_logon_bursts,
    (coalesce(s.suspicious_commands, 0) + coalesce(b.failed_logon_bursts, 0)) > 0 AS detected,
    e.first_seen,
    e.last_seen,
    t.attack_url
FROM gold.dim_techniques t
LEFT JOIN events e     USING (technique_id)
LEFT JOIN logons l     USING (technique_id)
LEFT JOIN executions x USING (technique_id)
LEFT JOIN actors a     USING (technique_id)
LEFT JOIN suspicious s USING (technique_id)
LEFT JOIN bursts b     USING (technique_id);

ALTER TABLE gold.mart_technique_summary ADD PRIMARY KEY (technique_id);
