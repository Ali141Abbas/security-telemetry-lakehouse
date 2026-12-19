-- Bronze tables are written only by ingestion/load_bronze.py.
-- They keep every event exactly as recorded so silver and gold can always be rebuilt.

-- Grain: one row per dataset (an OTRF recording of one simulated attack).
CREATE TABLE IF NOT EXISTS bronze.raw_dataset_metadata (
    dataset_id      text PRIMARY KEY,          -- e.g. SDWIN-190518202151
    title           text NOT NULL,
    description     text,
    technique_id    text,                      -- e.g. T1003
    sub_technique   text,                      -- e.g. 001 (nullable)
    tactics         text[],                    -- e.g. {TA0006}
    host_file_url   text,
    metadata        jsonb NOT NULL,            -- the full YAML, as JSON
    loaded_at       timestamptz NOT NULL DEFAULT now()
);

-- Grain: one row per event, exactly as recorded, plus where and when it was loaded.
CREATE TABLE IF NOT EXISTS bronze.raw_events (
    raw_event_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    dataset_id      text NOT NULL REFERENCES bronze.raw_dataset_metadata (dataset_id),
    source_file     text NOT NULL,             -- JSON file name inside the zip
    line_number     integer NOT NULL,          -- 1-based line in that file
    payload         jsonb NOT NULL,            -- the untouched event
    loaded_at       timestamptz NOT NULL DEFAULT now(),
    -- Natural key: re-loading a file can never duplicate an event.
    CONSTRAINT uq_raw_events_file_line UNIQUE (source_file, line_number)
);

CREATE INDEX IF NOT EXISTS ix_raw_events_dataset ON bronze.raw_events (dataset_id);

-- Grain: one row per file load attempt. Operational audit trail for the dashboard.
CREATE TABLE IF NOT EXISTS bronze.load_audit (
    load_id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    dataset_id      text NOT NULL,
    source_file     text NOT NULL,
    rows_read       integer NOT NULL,
    rows_loaded     integer NOT NULL,
    rows_rejected   integer NOT NULL,
    duration_ms     integer NOT NULL,
    loaded_at       timestamptz NOT NULL DEFAULT now()
);
