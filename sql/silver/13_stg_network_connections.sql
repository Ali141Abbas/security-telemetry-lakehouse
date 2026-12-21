-- silver.stg_network_connections
-- Grain: one row per network connection (Sysmon 3).
DROP TABLE IF EXISTS silver.stg_network_connections CASCADE;

CREATE TABLE silver.stg_network_connections AS
SELECT
    e.raw_event_id,
    e.dataset_id,
    e.event_time,
    e.host,
    e.payload->>'Image'                                        AS process_path,
    lower(regexp_replace(e.payload->>'Image', '^.*\\', ''))    AS process_name,
    lower(split_part(split_part(e.payload->>'User', '\', 1), '.', 1)) AS user_domain,
    lower(split_part(e.payload->>'User', '\', 2))              AS user_name,
    lower(split_part(split_part(e.payload->>'User', '\', 1), '.', 1)
          || '\' || split_part(e.payload->>'User', '\', 2))  AS user_key,
    lower(e.payload->>'Protocol')                              AS protocol,
    (e.payload->>'Initiated')::boolean                         AS is_outbound,
    (e.payload->>'SourceIp')::inet                             AS source_ip,
    (e.payload->>'SourcePort')::integer                        AS source_port,
    (e.payload->>'DestinationIp')::inet                        AS destination_ip,
    (e.payload->>'DestinationPort')::integer                   AS destination_port,
    nullif(e.payload->>'DestinationHostname', '')              AS destination_hostname,
    -- RFC 1918, loopback and link-local count as internal
    ((e.payload->>'DestinationIp')::inet <<= ANY (ARRAY[
        '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8',
        '::1/128', 'fe80::/10', '169.254.0.0/16']::inet[]))   AS is_internal_destination
FROM silver.stg_events AS e
WHERE e.log_source = 'sysmon'
  AND e.event_id = 3;

ALTER TABLE silver.stg_network_connections ADD PRIMARY KEY (raw_event_id);
