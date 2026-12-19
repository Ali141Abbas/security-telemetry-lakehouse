"""Database connection helper.

Reads standard libpq variables (PGHOST, PGPORT, PGDATABASE, PGUSER, PGPASSWORD,
PGSSLMODE) from the environment or a .env file, so the same code talks to a
local Docker Postgres or to Amazon RDS without changes.
"""

from __future__ import annotations

import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(REPO_ROOT / ".env")


def conninfo() -> str:
    """Build a libpq connection string from the environment (password left to libpq)."""
    parts = {
        "host": os.getenv("PGHOST", "localhost"),
        "port": os.getenv("PGPORT", "5432"),
        "dbname": os.getenv("PGDATABASE", "lakehouse"),
        "user": os.getenv("PGUSER", "lakehouse"),
        "sslmode": os.getenv("PGSSLMODE", "prefer"),
        "connect_timeout": os.getenv("PGCONNECT_TIMEOUT", "5"),
    }
    return " ".join(f"{k}={v}" for k, v in parts.items())


def connect(**kwargs) -> psycopg.Connection:
    """Open a new connection. PGPASSWORD is picked up by libpq from the environment."""
    return psycopg.connect(conninfo(), **kwargs)


def run_sql_file(conn: psycopg.Connection, path: Path) -> None:
    """Execute every statement in a .sql file."""
    conn.execute(path.read_text(encoding="utf-8"))
