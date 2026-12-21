-- gold.dim_users
-- Grain: one row per user account (domain\user), with first seen time and logon counts.
-- Accounts come from logons, process creations and network connections, so every
-- fact row finds its user.
DROP TABLE IF EXISTS gold.dim_users CASCADE;

CREATE TABLE gold.dim_users AS
WITH seen AS (
    SELECT user_key, target_user AS user_name, target_domain AS domain, event_time
    FROM silver.stg_logons
    UNION ALL
    SELECT user_key, user_name, user_domain, event_time
    FROM silver.stg_process_creations
    UNION ALL
    SELECT user_key, user_name, user_domain, event_time
    FROM silver.stg_network_connections
),
logons AS (
    SELECT user_key,
           count(*)                              AS logon_count,
           count(*) FILTER (WHERE NOT is_success) AS failed_logon_count,
           max(event_time) FILTER (WHERE is_success) AS last_successful_logon
    FROM silver.stg_logons
    GROUP BY user_key
)
SELECT
    row_number() OVER (ORDER BY s.user_key)::integer      AS user_id,
    s.user_key                                             AS account_name,   -- domain\user
    max(s.user_name)                                       AS user_name,
    max(s.domain)                                          AS domain,
    max(s.user_name) LIKE '%$'                             AS is_machine_account,
    -- built-in Windows identities, not people
    s.user_key LIKE 'nt authority\%'
        OR s.user_key LIKE 'window manager\%'
        OR s.user_key LIKE 'font driver host\%'
        OR max(s.user_name) IN ('anonymous logon', 'system', 'local service', 'network service')
                                                           AS is_builtin_account,
    min(s.event_time)                                      AS first_seen,
    max(s.event_time)                                      AS last_seen,
    coalesce(l.logon_count, 0)                             AS logon_count,
    coalesce(l.failed_logon_count, 0)                      AS failed_logon_count,
    l.last_successful_logon
FROM seen s
LEFT JOIN logons l USING (user_key)
GROUP BY s.user_key, l.logon_count, l.failed_logon_count, l.last_successful_logon;

ALTER TABLE gold.dim_users ADD PRIMARY KEY (user_id);
ALTER TABLE gold.dim_users ADD CONSTRAINT uq_dim_users_account UNIQUE (account_name);
