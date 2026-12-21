-- silver.stg_process_creations
-- Grain: one row per process start, from Security 4688 or Sysmon 1.
-- The two sources name the same facts differently; this model unifies them.
DROP TABLE IF EXISTS silver.stg_process_creations CASCADE;

CREATE TABLE silver.stg_process_creations AS
WITH unified AS (
    SELECT
        e.raw_event_id, e.dataset_id, e.event_time, e.host,
        'security_4688'                                         AS source,
        e.payload->>'NewProcessName'                            AS process_path,
        e.payload->>'CommandLine'                               AS command_line,
        e.payload->>'ParentProcessName'                         AS parent_process_path,
        NULL::text                                              AS parent_command_line,
        e.payload->>'SubjectDomainName'                         AS user_domain,
        e.payload->>'SubjectUserName'                           AS user_name,
        ('x' || lpad(substr(e.payload->>'NewProcessId', 3), 16, '0'))::bit(64)::bigint AS process_id,
        e.payload->>'MandatoryLabel'                            AS integrity_level
    FROM silver.stg_events e
    WHERE e.log_source = 'security' AND e.event_id = 4688

    UNION ALL

    SELECT
        e.raw_event_id, e.dataset_id, e.event_time, e.host,
        'sysmon_1',
        e.payload->>'Image',
        e.payload->>'CommandLine',
        e.payload->>'ParentImage',
        e.payload->>'ParentCommandLine',
        split_part(e.payload->>'User', '\', 1),
        split_part(e.payload->>'User', '\', 2),
        (e.payload->>'ProcessId')::bigint,
        e.payload->>'IntegrityLevel'
    FROM silver.stg_events e
    WHERE e.log_source = 'sysmon' AND e.event_id = 1
)
SELECT
    raw_event_id, dataset_id, event_time, host, source,
    process_path,
    lower(regexp_replace(process_path, '^.*\\', ''))           AS process_name,
    command_line,
    parent_process_path,
    lower(regexp_replace(parent_process_path, '^.*\\', ''))    AS parent_process_name,
    parent_command_line,
    lower(split_part(nullif(user_domain, '-'), '.', 1))        AS user_domain,   -- NetBIOS form, as in stg_logons
    lower(nullif(user_name, '-'))                              AS user_name,
    lower(coalesce(split_part(nullif(user_domain, '-'), '.', 1) || '\', '') || nullif(user_name, '-')) AS user_key,
    process_id,
    integrity_level
FROM unified;

ALTER TABLE silver.stg_process_creations ADD PRIMARY KEY (raw_event_id);
