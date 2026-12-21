-- silver.stg_logons
-- Grain: one row per logon attempt (Security 4624 success, 4625 failure).
DROP TABLE IF EXISTS silver.stg_logons CASCADE;

CREATE TABLE silver.stg_logons AS
SELECT
    e.raw_event_id,
    e.dataset_id,
    e.event_time,
    e.host,
    e.event_id,
    (e.event_id = 4624)                                        AS is_success,
    lower(e.payload->>'TargetUserName')                        AS target_user,
    -- Logons record the DNS domain (THESHIRE.LOCAL); Sysmon and 4688 record the
    -- NetBIOS name (THESHIRE). Keep the first label so both give one account.
    lower(split_part(nullif(e.payload->>'TargetDomainName', '-'), '.', 1)) AS target_domain,
    -- domain\user key; machine accounts end in '$'
    lower(coalesce(split_part(nullif(e.payload->>'TargetDomainName', '-'), '.', 1) || '\', '')
          || (e.payload->>'TargetUserName'))                   AS user_key,
    (e.payload->>'TargetUserName') LIKE '%$'                   AS is_machine_account,
    (e.payload->>'LogonType')::integer                         AS logon_type,
    CASE (e.payload->>'LogonType')::integer
        WHEN 2  THEN 'Interactive'
        WHEN 3  THEN 'Network'
        WHEN 4  THEN 'Batch'
        WHEN 5  THEN 'Service'
        WHEN 7  THEN 'Unlock'
        WHEN 8  THEN 'NetworkCleartext'
        WHEN 9  THEN 'NewCredentials'
        WHEN 10 THEN 'RemoteInteractive'
        WHEN 11 THEN 'CachedInteractive'
        ELSE 'Other'
    END                                                        AS logon_type_name,
    -- '-' and empty mean "no network source" (a local logon)
    CASE WHEN e.payload->>'IpAddress' ~ '^[0-9a-fA-F:.]+$'
         THEN (e.payload->>'IpAddress')::inet END              AS source_ip,
    nullif(nullif(e.payload->>'IpPort', '-'), '0')::integer    AS source_port,
    nullif(e.payload->>'WorkstationName', '-')                 AS source_workstation,
    e.payload->>'AuthenticationPackageName'                    AS auth_package,
    lower(e.payload->>'Status')                                AS failure_status,
    lower(e.payload->>'SubStatus')                             AS failure_sub_status
FROM silver.stg_events AS e
WHERE e.log_source = 'security'
  AND e.event_id IN (4624, 4625);

ALTER TABLE silver.stg_logons ADD PRIMARY KEY (raw_event_id);
