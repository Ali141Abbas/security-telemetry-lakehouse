-- gold.fct_process_executions
-- Grain: one row per process start, linked to host, user and technique.
--
-- Most starts are logged twice: Security 4688 and Sysmon 1. Counting both would
-- double every number, so the two are matched (same host, process ID and image
-- within 10 seconds) and the richer Sysmon row is kept. A 4688 with no Sysmon
-- twin is kept on its own. Flags record which logs saw each start.
DROP TABLE IF EXISTS gold.fct_process_executions CASCADE;

CREATE TABLE gold.fct_process_executions AS
WITH sysmon AS (
    SELECT * FROM silver.stg_process_creations WHERE source = 'sysmon_1'
),
security AS (
    SELECT * FROM silver.stg_process_creations WHERE source = 'security_4688'
),
pairs AS (  -- each 4688 matched to at most one Sysmon 1 (the closest in time)
    SELECT DISTINCT ON (w.raw_event_id)
           w.raw_event_id AS security_event_id, s.raw_event_id AS sysmon_event_id
    FROM security w
    JOIN sysmon s
      ON s.host = w.host
     AND s.process_id = w.process_id
     AND s.process_name = w.process_name
     AND abs(extract(epoch FROM s.event_time - w.event_time)) < 10
    ORDER BY w.raw_event_id, abs(extract(epoch FROM s.event_time - w.event_time))
),
executions AS (
    SELECT s.*, TRUE AS seen_by_sysmon, (p.security_event_id IS NOT NULL) AS seen_by_security
    FROM sysmon s
    LEFT JOIN pairs p ON p.sysmon_event_id = s.raw_event_id
    UNION ALL
    SELECT w.*, FALSE, TRUE
    FROM security w
    WHERE NOT EXISTS (SELECT 1 FROM pairs p WHERE p.security_event_id = w.raw_event_id)
)
SELECT
    e.raw_event_id                      AS execution_id,
    e.event_time,
    e.event_time::date                  AS event_date,
    h.host_id,
    u.user_id,
    m.technique_id,
    e.dataset_id,
    e.process_name,
    e.process_path,
    e.command_line,
    e.parent_process_name,
    e.parent_process_path,
    e.parent_command_line,
    e.process_id,
    e.integrity_level,
    length(e.command_line)              AS command_line_length,
    e.seen_by_sysmon,
    e.seen_by_security
FROM executions e
JOIN gold.dim_hosts h                ON h.host_name = e.host
JOIN gold.dim_users u                ON u.account_name = e.user_key
JOIN bronze.raw_dataset_metadata m   ON m.dataset_id = e.dataset_id;

ALTER TABLE gold.fct_process_executions ADD PRIMARY KEY (execution_id);
ALTER TABLE gold.fct_process_executions ADD FOREIGN KEY (host_id) REFERENCES gold.dim_hosts (host_id);
ALTER TABLE gold.fct_process_executions ADD FOREIGN KEY (user_id) REFERENCES gold.dim_users (user_id);
ALTER TABLE gold.fct_process_executions ADD FOREIGN KEY (technique_id) REFERENCES gold.dim_techniques (technique_id);
CREATE INDEX ON gold.fct_process_executions (event_time);
