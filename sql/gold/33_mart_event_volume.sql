-- gold.mart_event_volume
-- Grain: one row per technique, host, log source and 5-second bucket of a recording.
--
-- Feeds the "events over time" view. Each OTRF recording lasts 1-3 minutes and they
-- were captured weeks apart, so time is measured from the start of each recording
-- (seconds_since_start) as well as kept as absolute time (bucket_start).
DROP TABLE IF EXISTS gold.mart_event_volume CASCADE;

CREATE TABLE gold.mart_event_volume AS
WITH events AS (
    SELECT e.dataset_id, m.technique_id, e.host, e.log_source, e.event_time,
           min(e.event_time) OVER (PARTITION BY e.dataset_id) AS recording_start
    FROM silver.stg_events e
    JOIN bronze.raw_dataset_metadata m USING (dataset_id)
),
bucketed AS (
    SELECT technique_id, host, dataset_id, log_source, recording_start,
           (floor(extract(epoch FROM event_time - recording_start) / 5) * 5)::integer AS seconds_since_start
    FROM events
)
SELECT
    b.technique_id,
    h.host_id,
    b.dataset_id,
    b.log_source,
    b.seconds_since_start,
    b.recording_start + make_interval(secs => b.seconds_since_start) AS bucket_start,
    count(*)                                                         AS events
FROM bucketed b
JOIN gold.dim_hosts h ON h.host_name = b.host
GROUP BY b.technique_id, h.host_id, b.dataset_id, b.log_source, b.seconds_since_start, b.recording_start;

ALTER TABLE gold.mart_event_volume
    ADD PRIMARY KEY (technique_id, host_id, dataset_id, log_source, seconds_since_start);
ALTER TABLE gold.mart_event_volume ADD FOREIGN KEY (host_id) REFERENCES gold.dim_hosts (host_id);
ALTER TABLE gold.mart_event_volume ADD FOREIGN KEY (technique_id) REFERENCES gold.dim_techniques (technique_id);
