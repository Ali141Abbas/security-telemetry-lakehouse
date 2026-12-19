"""Data-quality checks on the warehouse, written as SQL.

Every check is a query that returns the number of BAD rows; the test passes
when that number is 0. This is the same idea as a dbt test, so moving to dbt
later is mostly copy and paste.

Run the pipeline first:  python -m pipeline.run_sql
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.db

# (check id, SQL returning a count of offending rows)
SILVER_CHECKS: list[tuple[str, str]] = [
    # ---------------------------------------------------------------- stg_events
    ("stg_events: row count matches bronze",
     "SELECT abs((SELECT count(*) FROM bronze.raw_events) - (SELECT count(*) FROM silver.stg_events))"),
    ("stg_events: event_time is never null",
     "SELECT count(*) FROM silver.stg_events WHERE event_time IS NULL"),
    ("stg_events: event_id is never null",
     "SELECT count(*) FROM silver.stg_events WHERE event_id IS NULL"),
    ("stg_events: host is never null or empty",
     "SELECT count(*) FROM silver.stg_events WHERE coalesce(host, '') = ''"),
    ("stg_events: host is a short lower-case name",
     "SELECT count(*) FROM silver.stg_events WHERE host <> lower(host) OR host LIKE '%.%'"),
    ("stg_events: channel is lower-case",
     "SELECT count(*) FROM silver.stg_events WHERE channel <> lower(channel)"),
    ("stg_events: log_source is a known value",
     "SELECT count(*) FROM silver.stg_events WHERE log_source NOT IN ('security','sysmon','powershell','other')"),
    ("stg_events: no event is in the future",
     "SELECT count(*) FROM silver.stg_events WHERE event_time > now()"),
    ("stg_events: no event predates the dataset collection (2019)",
     "SELECT count(*) FROM silver.stg_events WHERE event_time < '2019-01-01'"),
    # ---------------------------------------------------------------- stg_logons
    ("stg_logons: only 4624 and 4625",
     "SELECT count(*) FROM silver.stg_logons WHERE event_id NOT IN (4624, 4625)"),
    ("stg_logons: is_success agrees with event_id",
     "SELECT count(*) FROM silver.stg_logons WHERE is_success <> (event_id = 4624)"),
    ("stg_logons: target_user is never null",
     "SELECT count(*) FROM silver.stg_logons WHERE coalesce(target_user, '') = ''"),
    ("stg_logons: logon_type is a valid Windows logon type",
     "SELECT count(*) FROM silver.stg_logons WHERE logon_type NOT IN (0,2,3,4,5,7,8,9,10,11,12,13)"),
    ("stg_logons: failed logons carry a failure status",
     "SELECT count(*) FROM silver.stg_logons WHERE NOT is_success AND failure_status IS NULL"),
    ("stg_logons: every security logon event is captured",
     """SELECT abs((SELECT count(*) FROM silver.stg_events
                    WHERE log_source = 'security' AND event_id IN (4624, 4625))
                 - (SELECT count(*) FROM silver.stg_logons))"""),
    # ---------------------------------------------------------------- stg_process_creations
    ("stg_process_creations: source is 4688 or Sysmon 1",
     "SELECT count(*) FROM silver.stg_process_creations WHERE source NOT IN ('security_4688','sysmon_1')"),
    ("stg_process_creations: process path and command line present",
     "SELECT count(*) FROM silver.stg_process_creations WHERE process_path IS NULL OR command_line IS NULL"),
    ("stg_process_creations: process_name is a bare lower-case file name",
     "SELECT count(*) FROM silver.stg_process_creations WHERE process_name LIKE '%\\%' OR process_name <> lower(process_name)"),
    ("stg_process_creations: user_key is never null",
     "SELECT count(*) FROM silver.stg_process_creations WHERE user_key IS NULL"),
    # ---------------------------------------------------------------- stg_network_connections
    ("stg_network_connections: IPs are present",
     "SELECT count(*) FROM silver.stg_network_connections WHERE source_ip IS NULL OR destination_ip IS NULL"),
    ("stg_network_connections: ports are in 0..65535",
     """SELECT count(*) FROM silver.stg_network_connections
        WHERE source_port NOT BETWEEN 0 AND 65535 OR destination_port NOT BETWEEN 0 AND 65535"""),
    ("stg_network_connections: protocol is tcp or udp",
     "SELECT count(*) FROM silver.stg_network_connections WHERE protocol NOT IN ('tcp','udp')"),
]


@pytest.fixture(scope="module")
def silver_built(conn):
    exists = conn.execute("SELECT to_regclass('silver.stg_events') IS NOT NULL").fetchone()[0]
    if not exists:
        pytest.skip("Silver not built yet: run python -m pipeline.run_sql")
    return conn


@pytest.mark.parametrize("sql", [c[1] for c in SILVER_CHECKS], ids=[c[0] for c in SILVER_CHECKS])
def test_silver(silver_built, sql):
    bad = silver_built.execute(sql).fetchone()[0]
    assert bad == 0, f"{bad} offending rows"
