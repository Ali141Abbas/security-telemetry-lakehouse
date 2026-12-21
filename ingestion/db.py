"""Database connection helper.

Reads standard libpq variables (PGHOST, PGPORT, PGDATABASE, PGUSER, PGPASSWORD,
PGSSLMODE, PGSSLROOTCERT) from the environment or a .env file, so the same code
talks to a local Docker Postgres or to Amazon RDS without changes.

Security rules enforced here:
  * Passwords never appear in code or connection strings: libpq reads
    PGPASSWORD (or ~/.pgpass) itself.
  * A non-local host must use TLS (sslmode require / verify-ca / verify-full),
    so credentials and attack telemetry never cross a network in plaintext.
  * The dashboard connects with its own read-only role (DASHBOARD_PGUSER /
    DASHBOARD_PGPASSWORD) and every dashboard session is read-only.
"""

from __future__ import annotations

import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(REPO_ROOT / ".env")

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", ""}
TLS_MODES = {"require", "verify-ca", "verify-full"}


class InsecureConnectionError(RuntimeError):
    """Raised when a connection to a remote database would not use TLS."""


def conninfo(role: str = "pipeline") -> str:
    """Build a libpq connection string from the environment (no password in it)."""
    host = os.getenv("PGHOST", "localhost")
    sslmode = os.getenv("PGSSLMODE", "prefer")
    if host not in LOCAL_HOSTS and not host.startswith("/") and sslmode not in TLS_MODES:
        raise InsecureConnectionError(
            f"PGHOST={host} is remote but PGSSLMODE={sslmode}. "
            "Use PGSSLMODE=verify-full (with PGSSLROOTCERT) or at least require."
        )
    user = os.getenv("PGUSER", "lakehouse")
    if role == "dashboard":
        user = os.getenv("DASHBOARD_PGUSER", user)
    parts = {
        "host": host,
        "port": os.getenv("PGPORT", "5432"),
        "dbname": os.getenv("PGDATABASE", "lakehouse"),
        "user": user,
        "sslmode": sslmode,
        "connect_timeout": os.getenv("PGCONNECT_TIMEOUT", "5"),
        "application_name": f"lakehouse-{role}",
    }
    if os.getenv("PGSSLROOTCERT"):
        parts["sslrootcert"] = os.environ["PGSSLROOTCERT"]
    return " ".join(f"{k}={v}" for k, v in parts.items())


def connect(role: str = "pipeline", **kwargs) -> psycopg.Connection:
    """Open a connection for the pipeline (read/write) or the dashboard (read-only)."""
    if role == "dashboard" and os.getenv("DASHBOARD_PGPASSWORD"):
        kwargs.setdefault("password", os.environ["DASHBOARD_PGPASSWORD"])
    conn = psycopg.connect(conninfo(role), **kwargs)
    if role == "dashboard":
        conn.read_only = True  # defence in depth on top of the role's privileges
    return conn


def is_local() -> bool:
    return os.getenv("PGHOST", "localhost") in LOCAL_HOSTS


def run_sql_file(conn: psycopg.Connection, path: Path) -> None:
    """Execute every statement in a .sql file from this repository."""
    conn.execute(path.read_text(encoding="utf-8"))
