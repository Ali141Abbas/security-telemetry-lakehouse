-- gold.mart_failed_logon_bursts
-- Grain: one row per source and burst window in which the source made
--        5 or more failed logons within 10 minutes.
--
-- How it works:
--   1. Key each failed logon by its source: the IP when there is one, otherwise
--      the host it happened on (local sprays log IpAddress as '-').
--   2. A sliding window function counts, for every failure, how many failures
--      the same source made in the 10 minutes starting at that failure.
--   3. Gaps-and-islands groups failures less than 10 minutes apart into one
--      burst, so a long attack is one row, not dozens of overlapping windows.
--   4. Bursts whose busiest 10-minute window reached the threshold are kept and
--      labelled: many accounts with few tries each = password spray,
--      few accounts with many tries each = brute force.
DROP TABLE IF EXISTS gold.mart_failed_logon_bursts CASCADE;

CREATE TABLE gold.mart_failed_logon_bursts AS
WITH params AS (
    SELECT 5 AS min_failures, interval '10 minutes' AS window_size
),
failures AS (
    SELECT f.logon_id, f.event_time, f.host_id, f.user_id, f.technique_id, f.source_ip,
           CASE WHEN f.source_ip IS NOT NULL THEN 'ip' ELSE 'host' END          AS source_type,
           coalesce(host(f.source_ip), h.host_name)                             AS source_key
    FROM gold.fct_logons f
    JOIN gold.dim_hosts h USING (host_id)
    WHERE NOT f.is_success
),
sliding AS (
    SELECT fl.*,
           -- failures by this source in the 10 minutes starting at this one
           count(*) OVER (
               PARTITION BY source_key ORDER BY event_time
               RANGE BETWEEN CURRENT ROW AND '10 minutes'::interval FOLLOWING
           )                                                                    AS failures_next_10m,
           lag(event_time) OVER (PARTITION BY source_key ORDER BY event_time)   AS prev_time
    FROM failures fl
),
islands AS (
    SELECT s.*,
           sum(CASE WHEN prev_time IS NULL OR event_time - prev_time >= p.window_size THEN 1 ELSE 0 END)
               OVER (PARTITION BY source_key ORDER BY event_time)               AS burst_seq
    FROM sliding s CROSS JOIN params p
),
bursts AS (
    SELECT
        source_key,
        min(source_type)                                  AS source_type,
        burst_seq,
        min(event_time)                                   AS window_start,
        max(event_time)                                   AS window_end,
        count(*)                                          AS failed_attempts,
        max(failures_next_10m)                            AS peak_failures_10m,
        count(DISTINCT user_id)                           AS distinct_users,
        count(DISTINCT host_id)                           AS distinct_hosts,
        array_agg(DISTINCT user_id)                       AS user_ids,
        min(host_id)                                      AS first_host_id,
        mode() WITHIN GROUP (ORDER BY technique_id)       AS technique_id
    FROM islands
    GROUP BY source_key, burst_seq
)
SELECT
    row_number() OVER (ORDER BY b.window_start, b.source_key)::integer          AS burst_id,
    b.source_type,
    b.source_key,
    b.first_host_id                                                             AS host_id,
    b.technique_id,
    b.window_start,
    b.window_end,
    extract(epoch FROM b.window_end - b.window_start)::numeric(12, 3)           AS duration_seconds,
    b.failed_attempts,
    b.peak_failures_10m,
    b.distinct_users,
    b.distinct_hosts,
    (SELECT string_agg(u.user_name, ', ' ORDER BY u.user_name)
       FROM gold.dim_users u WHERE u.user_id = ANY (b.user_ids))                AS targeted_users,
    CASE WHEN b.distinct_users >= 0.8 * b.failed_attempts THEN 'password_spray'
         ELSE 'brute_force' END                                                 AS pattern,
    -- succeeded later from the same source? (the burst may have worked)
    EXISTS (
        SELECT 1 FROM gold.fct_logons s
        JOIN gold.dim_hosts h ON h.host_id = s.host_id
        WHERE s.is_success
          AND coalesce(host(s.source_ip), h.host_name) = b.source_key
          AND s.user_id = ANY (b.user_ids)
          AND s.event_time BETWEEN b.window_start AND b.window_end + interval '1 hour'
    )                                                                           AS followed_by_success
FROM bursts b CROSS JOIN params p
WHERE b.peak_failures_10m >= p.min_failures;

ALTER TABLE gold.mart_failed_logon_bursts ADD PRIMARY KEY (burst_id);
