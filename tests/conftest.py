"""Shared fixtures. DB tests skip cleanly when no PostgreSQL is reachable."""

from __future__ import annotations

import os

import psycopg
import pytest

from ingestion import db
from ingestion.load_bronze import bootstrap, metadata_row, upsert_metadata

TEST_DATASET = "TEST-PYTEST-0001"


@pytest.fixture(scope="session")
def conn():
    # DB tests insert and delete fixture rows. Never let them touch a remote
    # (e.g. production RDS) database by accident.
    if not db.is_local() and os.getenv("LAKEHOUSE_ALLOW_REMOTE_TESTS") != "1":
        pytest.skip("PGHOST is remote; set LAKEHOUSE_ALLOW_REMOTE_TESTS=1 to run DB tests against it")
    try:
        connection = db.connect(autocommit=True)  # each test step commits; teardown really deletes
    except psycopg.OperationalError as exc:
        pytest.skip(f"PostgreSQL not reachable: {exc}")
    bootstrap(connection)
    yield connection
    connection.close()


@pytest.fixture
def test_dataset(conn):
    """A throwaway dataset row; its events and audit rows are removed afterwards."""
    with conn.transaction():
        upsert_metadata(conn, metadata_row(TEST_DATASET, {
            "title": "pytest fixture dataset",
            "attack_mappings": [{"technique": "T9999", "tactics": ["TA0000"]}],
        }))
    yield TEST_DATASET
    with conn.transaction():
        conn.execute("DELETE FROM bronze.raw_events WHERE dataset_id = %s", (TEST_DATASET,))
        conn.execute("DELETE FROM bronze.load_audit WHERE dataset_id = %s", (TEST_DATASET,))
        conn.execute("DELETE FROM bronze.raw_dataset_metadata WHERE dataset_id = %s", (TEST_DATASET,))


# ------------------------------------------------------------------ strict mode
# Locally, DB tests skip when there is no database. In CI that would hide a
# broken pipeline behind a green tick, so LAKEHOUSE_STRICT_TESTS=1 turns every
# skip into a failure.
@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if os.getenv("LAKEHOUSE_STRICT_TESTS") == "1" and report.skipped:
        report.outcome = "failed"
        reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else report.longrepr
        report.longrepr = f"skipped in strict mode (LAKEHOUSE_STRICT_TESTS=1): {reason}"
