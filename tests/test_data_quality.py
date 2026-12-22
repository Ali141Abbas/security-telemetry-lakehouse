"""Data-quality checks on the warehouse, written as SQL.

Silver and gold checks. Every check is a query that returns the number of BAD rows; the test passes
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


GOLD_CHECKS: list[tuple[str, str]] = [
    # ---------------------------------------------------------------- uniqueness
    ("dim_hosts: host_name is unique",
     "SELECT count(*) FROM (SELECT host_name FROM gold.dim_hosts GROUP BY 1 HAVING count(*) > 1) d"),
    ("dim_users: account_name is unique",
     "SELECT count(*) FROM (SELECT account_name FROM gold.dim_users GROUP BY 1 HAVING count(*) > 1) d"),
    ("dim_techniques: technique_id is unique",
     "SELECT count(*) FROM (SELECT technique_id FROM gold.dim_techniques GROUP BY 1 HAVING count(*) > 1) d"),
    ("fct_logons: logon_id is unique",
     "SELECT count(*) FROM (SELECT logon_id FROM gold.fct_logons GROUP BY 1 HAVING count(*) > 1) d"),
    ("fct_process_executions: execution_id is unique",
     "SELECT count(*) FROM (SELECT execution_id FROM gold.fct_process_executions GROUP BY 1 HAVING count(*) > 1) d"),
    # ---------------------------------------------------------------- relationships
    ("fct_logons: every row points to an existing host, user and technique",
     """SELECT count(*) FROM gold.fct_logons f
        WHERE NOT EXISTS (SELECT 1 FROM gold.dim_hosts h WHERE h.host_id = f.host_id)
           OR NOT EXISTS (SELECT 1 FROM gold.dim_users u WHERE u.user_id = f.user_id)
           OR NOT EXISTS (SELECT 1 FROM gold.dim_techniques t WHERE t.technique_id = f.technique_id)"""),
    ("fct_process_executions: every row points to an existing host, user and technique",
     """SELECT count(*) FROM gold.fct_process_executions f
        WHERE NOT EXISTS (SELECT 1 FROM gold.dim_hosts h WHERE h.host_id = f.host_id)
           OR NOT EXISTS (SELECT 1 FROM gold.dim_users u WHERE u.user_id = f.user_id)
           OR NOT EXISTS (SELECT 1 FROM gold.dim_techniques t WHERE t.technique_id = f.technique_id)"""),
    # ---------------------------------------------------------------- completeness
    ("fct_logons: no logon attempt is lost between silver and gold",
     "SELECT abs((SELECT count(*) FROM silver.stg_logons) - (SELECT count(*) FROM gold.fct_logons))"),
    ("fct_process_executions: every Sysmon 1 start is kept",
     """SELECT count(*) FROM silver.stg_process_creations s
        WHERE s.source = 'sysmon_1'
          AND NOT EXISTS (SELECT 1 FROM gold.fct_process_executions f WHERE f.execution_id = s.raw_event_id)"""),
    ("fct_process_executions: no process start is counted twice",
     """SELECT count(*) FROM gold.fct_process_executions a
        JOIN gold.fct_process_executions b
          ON a.execution_id < b.execution_id AND a.host_id = b.host_id
         AND a.process_id = b.process_id AND a.process_name = b.process_name
         AND abs(extract(epoch FROM a.event_time - b.event_time)) < 10"""),
    ("dim_users: logon_count agrees with fct_logons",
     """SELECT count(*) FROM gold.dim_users u
        WHERE u.logon_count <> (SELECT count(*) FROM gold.fct_logons f WHERE f.user_id = u.user_id)"""),
    # ---------------------------------------------------------------- valid values / own rules
    ("dim_hosts: first_seen is not after last_seen",
     "SELECT count(*) FROM gold.dim_hosts WHERE first_seen > last_seen"),
    ("dim_techniques: every technique has a name and a tactic",
     "SELECT count(*) FROM gold.dim_techniques WHERE technique_name = technique_id OR primary_tactic IS NULL"),
    ("dim_techniques: IDs look like ATT&CK technique IDs",
     "SELECT count(*) FROM gold.dim_techniques WHERE technique_id !~ '^T[0-9]{4}$'"),
    ("dim_users: one account per person across log sources (no DNS-style domains)",
     "SELECT count(*) FROM gold.dim_users WHERE domain LIKE '%.%'"),
    ("fct_logons: no logon timestamp is in the future",
     "SELECT count(*) FROM gold.fct_logons WHERE event_time > now()"),
]


MART_CHECKS: list[tuple[str, str]] = [
    # ---------------------------------------------------------------- failed-logon bursts
    ("mart_failed_logon_bursts: every burst crossed the threshold",
     "SELECT count(*) FROM gold.mart_failed_logon_bursts WHERE peak_failures_10m < 5 OR failed_attempts < peak_failures_10m"),
    ("mart_failed_logon_bursts: windows are well-formed",
     "SELECT count(*) FROM gold.mart_failed_logon_bursts WHERE window_start > window_end OR source_key IS NULL"),
    ("mart_failed_logon_bursts: pattern is spray or brute force",
     "SELECT count(*) FROM gold.mart_failed_logon_bursts WHERE pattern NOT IN ('password_spray', 'brute_force')"),
    ("mart_failed_logon_bursts: the T1110 password spray is detected",
     """SELECT CASE WHEN EXISTS (SELECT 1 FROM gold.mart_failed_logon_bursts
                                WHERE technique_id = 'T1110' AND pattern = 'password_spray') THEN 0 ELSE 1 END"""),
    # ---------------------------------------------------------------- suspicious commands
    ("mart_suspicious_commands: every row is a real process execution",
     """SELECT count(*) FROM gold.mart_suspicious_commands m
        WHERE NOT EXISTS (SELECT 1 FROM gold.fct_process_executions f WHERE f.execution_id = m.execution_id)"""),
    ("mart_suspicious_commands: severity and rules are valid",
     """SELECT count(*) FROM gold.mart_suspicious_commands
        WHERE severity NOT IN ('critical','high','medium','low') OR cardinality(rule_ids) = 0"""),
    ("mart_suspicious_commands: known attacks are caught (LSASS dump, encoded PowerShell, backdoor user, BITS download)",
     """SELECT 4 - count(DISTINCT r) FROM gold.mart_suspicious_commands, unnest(rule_ids) r
        WHERE r IN ('SC01', 'SC03', 'SC04', 'SC05')"""),
    ("mart_suspicious_commands: routine Windows services are not flagged",
     """SELECT count(*) FROM gold.mart_suspicious_commands
        WHERE process_name IN ('svchost.exe', 'conhost.exe', 'searchprotocolhost.exe', 'dllhost.exe')"""),
    # ---------------------------------------------------------------- technique summary
    ("mart_technique_summary: one row per technique",
     "SELECT abs((SELECT count(*) FROM gold.dim_techniques) - (SELECT count(*) FROM gold.mart_technique_summary))"),
    ("mart_technique_summary: totals reconcile with the facts",
     """SELECT abs((SELECT sum(process_executions) FROM gold.mart_technique_summary)
                 - (SELECT count(*) FROM gold.fct_process_executions))
             + abs((SELECT sum(logon_attempts) FROM gold.mart_technique_summary)
                 - (SELECT count(*) FROM gold.fct_logons))"""),
    ("mart_technique_summary: every simulated technique triggers at least one detection",
     "SELECT count(*) FROM gold.mart_technique_summary WHERE NOT detected"),
    # ---------------------------------------------------------------- event volume
    ("mart_event_volume: every silver event is counted exactly once",
     "SELECT abs((SELECT sum(events) FROM gold.mart_event_volume) - (SELECT count(*) FROM silver.stg_events))"),
    ("mart_event_volume: buckets sit inside a recording (0 to 1 hour)",
     "SELECT count(*) FROM gold.mart_event_volume WHERE seconds_since_start NOT BETWEEN 0 AND 3600 OR events <= 0"),
]


@pytest.fixture(scope="module")
def gold_built(conn):
    exists = conn.execute("SELECT to_regclass('gold.fct_process_executions') IS NOT NULL").fetchone()[0]
    if not exists:
        pytest.skip("Gold not built yet: run python -m pipeline.run_sql")
    return conn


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


@pytest.mark.parametrize("sql", [c[1] for c in GOLD_CHECKS], ids=[c[0] for c in GOLD_CHECKS])
def test_gold(gold_built, sql):
    bad = gold_built.execute(sql).fetchone()[0]
    assert bad == 0, f"{bad} offending rows"


@pytest.mark.parametrize("sql", [c[1] for c in MART_CHECKS], ids=[c[0] for c in MART_CHECKS])
def test_marts(gold_built, sql):
    exists = gold_built.execute("SELECT to_regclass('gold.mart_technique_summary') IS NOT NULL").fetchone()[0]
    if not exists:
        pytest.skip("Marts not built yet: run python -m pipeline.run_sql")
    bad = gold_built.execute(sql).fetchone()[0]
    assert bad == 0, f"{bad} offending rows"
