"""Tests for the bronze loader: parsing rules, idempotency and source-to-table row counts."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from ingestion.download import host_zip_url
from ingestion.load_bronze import RAW_DIR, clean_line, iter_archive, load_file, metadata_row, parse_lines

GOOD = json.dumps({"EventID": 4624, "Hostname": "WORKSTATION5", "Channel": "Security"})


# ----------------------------------------------------------------- pure parsing (no DB)
def test_blank_lines_are_ignored_not_rejected():
    result = parse_lines([GOOD, "", "   \n", GOOD])
    assert result.rows_read == 2
    assert result.rejected == 0
    assert [n for n, _ in result.rows] == [1, 4]  # original line numbers are kept


def test_malformed_lines_are_rejected_without_crashing():
    result = parse_lines([GOOD, "{not json", '["a", "list"]', "42", GOOD])
    assert result.rows_read == 5
    assert result.rejected == 3
    assert len(result.rows) == 2


def test_nul_characters_are_stripped_for_jsonb():
    cleaned = clean_line(json.dumps({"CommandLine": "cmd.exe\u0000"}))
    assert "\\u0000" not in cleaned
    assert json.loads(cleaned)["CommandLine"] == "cmd.exe"


def test_empty_input_yields_nothing():
    result = parse_lines([])
    assert (result.rows_read, result.rejected, result.rows) == (0, 0, [])


def test_metadata_row_extracts_attack_mapping():
    row = metadata_row("SDWIN-X", {
        "title": " Empire DCSync ",
        "attack_mappings": [{"technique": "T1003", "sub-technique": "006", "tactics": ["TA0006"]}],
        "files": [{"type": "Host", "link": "https://example.test/a.zip"}],
    })
    assert row["title"] == "Empire DCSync"
    assert (row["technique_id"], row["sub_technique"], row["tactics"]) == ("T1003", "006", ["TA0006"])
    assert row["host_file_url"] == "https://example.test/a.zip"


def test_host_zip_url_skips_network_captures():
    meta = {"files": [{"type": "Network", "link": "n.zip"}, {"type": "Host", "link": "h.zip"}]}
    assert host_zip_url(meta) == "h.zip"
    assert host_zip_url({"files": []}) is None


def test_iter_archive_reads_json_members(tmp_path: Path):
    archive = tmp_path / "sample.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("sample.json", f"{GOOD}\n{GOOD}\n")
        zf.writestr("README.txt", "not an event file")
    members = [(name, list(lines)) for name, lines in iter_archive(archive)]
    assert [m[0] for m in members] == ["sample.json"]
    assert len(members[0][1]) == 2


def test_downloaded_archives_are_not_empty():
    archives = list(RAW_DIR.glob("*/*.zip"))
    if not archives:
        pytest.skip("No datasets downloaded yet (run python -m ingestion.download)")
    for archive in archives:
        assert archive.stat().st_size > 0, f"{archive} is empty"
        assert any(True for _ in iter_archive(archive)), f"{archive} has no .json member"


# ----------------------------------------------------------------- database behaviour
@pytest.mark.db
def test_row_count_matches_source(conn, test_dataset):
    lines = [GOOD] * 25 + ["garbage"]
    stats = load_file(conn, test_dataset, "pytest_rowcount.json", lines)
    loaded = conn.execute(
        "SELECT count(*) FROM bronze.raw_events WHERE source_file = 'pytest_rowcount.json'"
    ).fetchone()[0]
    assert stats["rows_loaded"] == loaded == 25
    assert stats["rows_rejected"] == 1


@pytest.mark.db
def test_loading_twice_does_not_duplicate(conn, test_dataset):
    lines = [GOOD] * 10
    load_file(conn, test_dataset, "pytest_idempotent.json", lines)
    load_file(conn, test_dataset, "pytest_idempotent.json", lines)
    count = conn.execute(
        "SELECT count(*) FROM bronze.raw_events WHERE source_file = 'pytest_idempotent.json'"
    ).fetchone()[0]
    assert count == 10


@pytest.mark.db
def test_every_load_is_audited(conn, test_dataset):
    load_file(conn, test_dataset, "pytest_audit.json", [GOOD, "bad"])
    row = conn.execute(
        "SELECT rows_read, rows_loaded, rows_rejected FROM bronze.load_audit "
        "WHERE source_file = 'pytest_audit.json' ORDER BY load_id DESC LIMIT 1"
    ).fetchone()
    assert row == (2, 1, 1)


@pytest.mark.db
def test_payload_is_stored_untouched(conn, test_dataset):
    load_file(conn, test_dataset, "pytest_payload.json", [GOOD])
    payload = conn.execute(
        "SELECT payload FROM bronze.raw_events WHERE source_file = 'pytest_payload.json'"
    ).fetchone()[0]
    assert payload == json.loads(GOOD)


@pytest.mark.db
def test_bronze_matches_downloaded_files(conn):
    """Every downloaded archive is fully represented in bronze.raw_events."""
    archives = list(RAW_DIR.glob("*/*.zip"))
    if not archives:
        pytest.skip("No datasets downloaded yet")
    for archive in archives:
        for source_file, lines in iter_archive(archive):
            expected = len(parse_lines(lines).rows)
            actual = conn.execute(
                "SELECT count(*) FROM bronze.raw_events WHERE source_file = %s", (source_file,)
            ).fetchone()[0]
            assert actual == expected, f"{source_file}: {actual} in bronze vs {expected} in file"
