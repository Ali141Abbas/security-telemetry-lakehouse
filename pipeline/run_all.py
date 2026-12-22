"""Rebuild the whole lakehouse with one command.

    python -m pipeline.run_all              # download → bronze → silver/gold → tests
    python -m pipeline.run_all --skip-tests # build only
    python -m pipeline.run_all --from build # reuse bronze, rebuild silver and gold

Each step is the same code the individual commands run, so nothing here is
special. The run stops at the first failing step and exits non-zero, which is
what CI and schedulers need.
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from collections.abc import Callable

import pytest

from ingestion import download, load_bronze
from ingestion.db import connect
from pipeline import run_sql

log = logging.getLogger("run_all")

# Headline tables printed at the end, so a run shows what it produced.
SUMMARY_TABLES = [
    "bronze.raw_events",
    "silver.stg_events",
    "gold.fct_logons",
    "gold.fct_process_executions",
    "gold.mart_failed_logon_bursts",
    "gold.mart_suspicious_commands",
]


def _tests() -> int:
    # -p no:cacheprovider: don't write .pytest_cache during pipeline runs.
    return int(pytest.main(["-q", "-p", "no:cacheprovider"]))


STEPS: list[tuple[str, str, Callable[[], int]]] = [
    ("download", "Download and verify datasets", lambda: download.main([])),
    ("bronze", "Load bronze", load_bronze.main),
    ("build", "Build silver and gold", lambda: run_sql.main([])),
    ("test", "Data-quality, detection and security tests", _tests),
]
STEP_NAMES = [name for name, _, _ in STEPS]


def summary() -> None:
    from psycopg import sql

    with connect() as conn:
        for table in SUMMARY_TABLES:
            schema, name = table.split(".")
            count = conn.execute(
                sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(schema, name))
            ).fetchone()[0]
            log.info("  %-34s %10s rows", table, f"{count:,}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--from", dest="start", choices=STEP_NAMES, default="download",
                        help="start at this step (earlier steps' output is reused)")
    parser.add_argument("--skip-tests", action="store_true", help="build only; don't run the test suite")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    steps = STEPS[STEP_NAMES.index(args.start):]
    if args.skip_tests:
        steps = [s for s in steps if s[0] != "test"]

    started = time.perf_counter()
    timings: list[tuple[str, float]] = []
    for i, (_, title, func) in enumerate(steps, 1):
        log.info("\n━━ [%d/%d] %s ━━", i, len(steps), title)
        t0 = time.perf_counter()
        code = func()
        timings.append((title, time.perf_counter() - t0))
        if code:
            log.error("\n✗ %s failed (exit %d). Stopping.", title, code)
            return code

    log.info("\n━━ Summary ━━")
    for title, seconds in timings:
        log.info("  ✓ %-44s %6.1fs", title, seconds)
    summary()
    log.info("\nLakehouse rebuilt in %.1fs", time.perf_counter() - started)
    return 0


if __name__ == "__main__":
    sys.exit(main())
