-- gold.dim_hosts
-- Grain: one row per host (short, lower-case name), with first and last seen times.
DROP TABLE IF EXISTS gold.dim_hosts CASCADE;

CREATE TABLE gold.dim_hosts AS
WITH activity AS (
    SELECT host,
           min(event_time)              AS first_seen,
           max(event_time)              AS last_seen,
           count(*)                     AS event_count,
           count(DISTINCT dataset_id)   AS dataset_count
    FROM silver.stg_events
    GROUP BY host
),
fqdn AS (  -- the most common full spelling, for display
    SELECT DISTINCT ON (host) host, host_fqdn
    FROM silver.stg_events
    WHERE host_fqdn LIKE '%.%'
    GROUP BY host, host_fqdn
    ORDER BY host, count(*) DESC
)
SELECT
    row_number() OVER (ORDER BY a.host)::integer   AS host_id,
    a.host                                          AS host_name,
    coalesce(f.host_fqdn, a.host)                   AS host_fqdn,
    -- Domain controllers in the OTRF lab are named *dc; the 4624 network-logon
    -- volume on them confirms it (see docs/data-dictionary.md).
    a.host LIKE '%dc'                               AS is_domain_controller,
    a.first_seen,
    a.last_seen,
    a.event_count,
    a.dataset_count
FROM activity a
LEFT JOIN fqdn f USING (host);

ALTER TABLE gold.dim_hosts ADD PRIMARY KEY (host_id);
ALTER TABLE gold.dim_hosts ADD CONSTRAINT uq_dim_hosts_name UNIQUE (host_name);
