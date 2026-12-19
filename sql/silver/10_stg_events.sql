-- silver.stg_events
-- Grain: one row per bronze event, with typed and normalised common fields.
-- Fixes found while profiling bronze:
--   * time lives in @timestamp (ISO 8601, UTC) or, for one dataset, TimeCreated (no zone, UTC)
--   * the same host appears as WORKSTATION5 and workstation5.theshire.local
--   * the Security channel appears as both 'Security' and 'security'
DROP TABLE IF EXISTS silver.stg_events CASCADE;

CREATE TABLE silver.stg_events AS
SELECT
    r.raw_event_id,
    r.dataset_id,
    coalesce(
        (r.payload->>'@timestamp')::timestamptz,
        (r.payload->>'TimeCreated')::timestamp AT TIME ZONE 'UTC'
    )                                                          AS event_time,
    (r.payload->>'EventID')::integer                           AS event_id,
    lower(r.payload->>'Channel')                               AS channel,
    CASE
        WHEN r.payload->>'Channel' ILIKE '%sysmon%'      THEN 'sysmon'
        WHEN lower(r.payload->>'Channel') = 'security'   THEN 'security'
        WHEN r.payload->>'Channel' ILIKE '%powershell%'  THEN 'powershell'
        ELSE 'other'
    END                                                        AS log_source,
    lower(split_part(r.payload->>'Hostname', '.', 1))          AS host,
    lower(r.payload->>'Hostname')                              AS host_fqdn,
    r.payload->>'SourceName'                                   AS provider,
    r.payload,
    r.loaded_at
FROM bronze.raw_events AS r;

ALTER TABLE silver.stg_events ADD PRIMARY KEY (raw_event_id);
CREATE INDEX ON silver.stg_events (log_source, event_id);
CREATE INDEX ON silver.stg_events (event_time);
