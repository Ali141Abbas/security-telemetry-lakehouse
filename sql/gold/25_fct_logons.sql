-- gold.fct_logons
-- Grain: one row per logon attempt, linked to host, user and technique.
-- Technique comes from the dataset label: every event recorded during a
-- simulation inherits that simulation's ATT&CK technique (see docs).
DROP TABLE IF EXISTS gold.fct_logons CASCADE;

CREATE TABLE gold.fct_logons AS
SELECT
    l.raw_event_id                      AS logon_id,
    l.event_time,
    l.event_time::date                  AS event_date,
    h.host_id,
    u.user_id,
    m.technique_id,
    l.dataset_id,
    l.is_success,
    l.logon_type,
    l.logon_type_name,
    l.source_ip,
    l.source_workstation,
    l.auth_package,
    l.failure_status,
    l.failure_sub_status,
    l.is_machine_account
FROM silver.stg_logons l
JOIN gold.dim_hosts h                ON h.host_name = l.host
JOIN gold.dim_users u                ON u.account_name = l.user_key
JOIN bronze.raw_dataset_metadata m   ON m.dataset_id = l.dataset_id;

ALTER TABLE gold.fct_logons ADD PRIMARY KEY (logon_id);
ALTER TABLE gold.fct_logons ADD FOREIGN KEY (host_id) REFERENCES gold.dim_hosts (host_id);
ALTER TABLE gold.fct_logons ADD FOREIGN KEY (user_id) REFERENCES gold.dim_users (user_id);
ALTER TABLE gold.fct_logons ADD FOREIGN KEY (technique_id) REFERENCES gold.dim_techniques (technique_id);
CREATE INDEX ON gold.fct_logons (event_time);
