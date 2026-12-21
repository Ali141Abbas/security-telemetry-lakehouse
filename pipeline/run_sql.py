"""Run every .sql file under sql/ in number order.

Files are named NN_name.sql. The number decides the run order across folders:
00-09 bronze setup, 10-19 silver, 20-39 gold. Each file runs in its own
transaction, so a failing model stops the run and leaves earlier tables intact.

Usage:
  python -m pipeline.run_sql              # run everything
  python -m pipeline.run_sql --layer silver
  python -m pipeline.run_sql --list       # show the plan without running
"""

from __future__ import annotations

import argparse
import logging
import re
import sys
import time
from pathlib import Path

from psycopg import sql

from ingestion.db import REPO_ROOT, connect

SQL_DIR = REPO_ROOT / "sql"
NUMBERED = re.compile(r"^(\d+)_.+\.sql$")

log = logging.getLogger("run_sql")


def discover(sql_dir: Path = SQL_DIR, layer: str | None = None) -> list[Path]:
    """Return numbered .sql files sorted by their number, then name."""
    files = [p for p in sql_dir.rglob("*.sql") if NUMBERED.match(p.name)]
    if layer:
        files = [p for p in files if p.parent.name == layer or p.parent == sql_dir]
    return sorted(files, key=lambda p: (int(NUMBERED.match(p.name).group(1)), p.name))


def table_name(path: Path) -> str | None:
    """'10_stg_events.sql' in sql/silver -> 'silver.stg_events' (None for setup files)."""
    if path.parent == SQL_DIR or path.parent.name == "bronze":
        return None
    return f"{path.parent.name}.{path.stem.split('_', 1)[1]}"


def run(files: list[Path]) -> list[dict]:
    results = []
    with connect() as conn:
        for path in files:
            started = time.perf_counter()
            with conn.transaction():
                conn.execute(path.read_text(encoding="utf-8"))
            ms = int((time.perf_counter() - started) * 1000)
            name = table_name(path)
            rows = None
            if name:  # quote the schema and table as identifiers, never as raw text
                schema, table = name.split(".", 1)
                count_sql = sql.SQL("SELECT count(*) FROM {}.{}").format(sql.Identifier(schema), sql.Identifier(table))
                rows = conn.execute(count_sql).fetchone()[0]
            results.append({"file": str(path.relative_to(REPO_ROOT)), "table": name, "rows": rows, "ms": ms})
            log.info("  ✓ %-42s %8s rows  %6d ms", path.relative_to(SQL_DIR),
                     f"{rows:,}" if rows is not None else "-", ms)
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--layer", choices=["bronze", "silver", "gold"], help="only run one layer (plus setup)")
    parser.add_argument("--list", action="store_true", help="print the run order and exit")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    files = discover(layer=args.layer)
    if args.list:
        for p in files:
            print(p.relative_to(REPO_ROOT))
        return 0
    started = time.perf_counter()
    log.info("Running %d SQL files", len(files))
    run(files)
    log.info("Done in %.1fs", time.perf_counter() - started)
    return 0


if __name__ == "__main__":
    sys.exit(main())
