"""Load downloaded OTRF datasets into the bronze schema.

Bronze rule: store every event exactly as recorded. The only change made here is
dropping NUL characters, which PostgreSQL jsonb cannot store.

Guarantees (each one is covered by tests/test_load_bronze.py):
  * Idempotent: each file is replaced inside one transaction, so loading twice
    never duplicates rows and a failed load leaves the old rows in place.
  * Robust: empty and malformed lines are counted and skipped, never fatal.
  * Fast: rows are streamed with COPY rather than row-by-row INSERTs.
  * Audited: every file load writes one row to bronze.load_audit.

Usage:  python -m ingestion.load_bronze
"""

from __future__ import annotations

import json
import logging
import sys
import time
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

import psycopg
import yaml
from psycopg.types.json import Jsonb

from ingestion.db import REPO_ROOT, connect, run_sql_file
from ingestion.download import load_config, verify

DATA_DIR = REPO_ROOT / "data"
METADATA_DIR = DATA_DIR / "metadata"
RAW_DIR = DATA_DIR / "raw"
BOOTSTRAP_SQL = [REPO_ROOT / "sql" / "00_schemas.sql", REPO_ROOT / "sql" / "bronze" / "01_raw_tables.sql"]

log = logging.getLogger("load_bronze")


# --------------------------------------------------------------------------- parsing
@dataclass
class ParseResult:
    rows: list[tuple[int, str]] = field(default_factory=list)  # (line_number, json text)
    rows_read: int = 0
    rejected: int = 0


def clean_line(raw: str) -> str | None:
    """Return a normalised JSON object string, or None if the line is unusable."""
    raw = raw.strip()
    if not raw:
        return None
    try:
        event = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(event, dict):
        return None
    # jsonb rejects \u0000; it is never meaningful in Windows event fields.
    return json.dumps(event, ensure_ascii=False).replace("\\u0000", "")


def parse_lines(lines: Iterable[str]) -> ParseResult:
    """Parse JSON-lines text. Blank lines are ignored; malformed lines are rejected."""
    result = ParseResult()
    for line_number, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        result.rows_read += 1
        cleaned = clean_line(raw)
        if cleaned is None:
            result.rejected += 1
            continue
        result.rows.append((line_number, cleaned))
    return result


MAX_MEMBER_BYTES = 1024 * 1024 * 1024   # 1 GiB uncompressed per file
MAX_COMPRESSION_RATIO = 200             # JSON logs compress ~10-60x; bombs go far higher


class UnsafeArchiveError(RuntimeError):
    """Raised for zip members that look like a decompression bomb."""


def iter_archive(zip_path: Path, max_bytes: int = MAX_MEMBER_BYTES,
                 max_ratio: int = MAX_COMPRESSION_RATIO) -> Iterator[tuple[str, Iterator[str]]]:
    """Yield (member_name, line iterator) for every .json file in a zip archive.

    Members are streamed from memory, never extracted to disk, so paths inside the
    archive (e.g. ../../etc) cannot write anywhere. Oversized or suspiciously
    compressed members are refused before any byte is decompressed.
    """
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            member = info.filename
            if not member.endswith(".json") or member.startswith("__MACOSX"):
                continue
            ratio = info.file_size / max(info.compress_size, 1)
            if info.file_size > max_bytes or ratio > max_ratio:
                raise UnsafeArchiveError(
                    f"{zip_path.name}:{member} is {info.file_size} bytes at {ratio:.0f}x compression; refusing"
                )
            with zf.open(info) as fh:
                yield Path(member).name, (b.decode("utf-8", errors="replace") for b in fh)


# --------------------------------------------------------------------------- metadata
def metadata_row(ds_id: str, meta: dict) -> dict:
    mapping = (meta.get("attack_mappings") or [{}])[0] or {}
    sub = mapping.get("sub-technique")
    host_url = next(
        (f.get("link") for f in meta.get("files") or [] if str(f.get("type", "")).lower() == "host"),
        None,
    )
    return {
        "dataset_id": ds_id,
        "title": (meta.get("title") or ds_id).strip(),
        "description": meta.get("description"),
        "technique_id": mapping.get("technique"),
        "sub_technique": str(sub) if sub not in (None, "") else None,
        "tactics": [str(t) for t in mapping.get("tactics") or []],
        "host_file_url": host_url,
        "metadata": Jsonb(json.loads(json.dumps(meta, default=str))),
    }


def upsert_metadata(conn: psycopg.Connection, row: dict) -> None:
    conn.execute(
        """
        INSERT INTO bronze.raw_dataset_metadata
            (dataset_id, title, description, technique_id, sub_technique, tactics, host_file_url, metadata)
        VALUES (%(dataset_id)s, %(title)s, %(description)s, %(technique_id)s, %(sub_technique)s,
                %(tactics)s, %(host_file_url)s, %(metadata)s)
        ON CONFLICT (dataset_id) DO UPDATE SET
            title = EXCLUDED.title, description = EXCLUDED.description,
            technique_id = EXCLUDED.technique_id, sub_technique = EXCLUDED.sub_technique,
            tactics = EXCLUDED.tactics, host_file_url = EXCLUDED.host_file_url,
            metadata = EXCLUDED.metadata, loaded_at = now()
        """,
        row,
    )


# --------------------------------------------------------------------------- events
def load_file(conn: psycopg.Connection, ds_id: str, source_file: str, lines: Iterable[str]) -> dict:
    """Replace one source file's events in a single transaction. Returns load stats."""
    started = time.perf_counter()
    parsed = parse_lines(lines)
    with conn.transaction():
        conn.execute("DELETE FROM bronze.raw_events WHERE source_file = %s", (source_file,))
        with conn.cursor() as cur:
            with cur.copy(
                "COPY bronze.raw_events (dataset_id, source_file, line_number, payload) FROM STDIN"
            ) as copy:
                for line_number, payload in parsed.rows:
                    copy.write_row((ds_id, source_file, line_number, payload))
        stats = {
            "dataset_id": ds_id,
            "source_file": source_file,
            "rows_read": parsed.rows_read,
            "rows_loaded": len(parsed.rows),
            "rows_rejected": parsed.rejected,
            "duration_ms": int((time.perf_counter() - started) * 1000),
        }
        conn.execute(
            """
            INSERT INTO bronze.load_audit
                (dataset_id, source_file, rows_read, rows_loaded, rows_rejected, duration_ms)
            VALUES (%(dataset_id)s, %(source_file)s, %(rows_read)s, %(rows_loaded)s,
                    %(rows_rejected)s, %(duration_ms)s)
            """,
            stats,
        )
    return stats


def bootstrap(conn: psycopg.Connection) -> None:
    """Create the schemas and bronze tables if they do not exist yet."""
    for path in BOOTSTRAP_SQL:
        run_sql_file(conn, path)
    conn.commit()


def load_all(conn: psycopg.Connection, metadata_dir: Path = METADATA_DIR, raw_dir: Path = RAW_DIR) -> list[dict]:
    bootstrap(conn)
    pins = {d["id"]: d.get("sha256") for d in load_config()["datasets"]}
    results = []
    meta_files = sorted(metadata_dir.glob("*.yaml"))
    if not meta_files:
        raise SystemExit("No metadata found. Run `python -m ingestion.download` first.")
    for meta_path in meta_files:
        ds_id = meta_path.stem
        meta = yaml.safe_load(meta_path.read_text(encoding="utf-8"))
        with conn.transaction():
            upsert_metadata(conn, metadata_row(ds_id, meta))
        for zip_path in sorted((raw_dir / ds_id).glob("*.zip")):
            verify(zip_path, pins.get(ds_id))  # re-check the pin right before loading
            for source_file, lines in iter_archive(zip_path):
                stats = load_file(conn, ds_id, source_file, lines)
                results.append(stats)
                log.info("%-20s %7d loaded  %3d rejected  %5d ms  %s", ds_id, stats["rows_loaded"],
                         stats["rows_rejected"], stats["duration_ms"], source_file)
    return results


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    started = time.perf_counter()
    with connect() as conn:
        results = load_all(conn)
    loaded = sum(r["rows_loaded"] for r in results)
    rejected = sum(r["rows_rejected"] for r in results)
    log.info("\nBronze ready: %d events from %d files (%d rejected) in %.1fs",
             loaded, len(results), rejected, time.perf_counter() - started)
    return 0


if __name__ == "__main__":
    sys.exit(main())
