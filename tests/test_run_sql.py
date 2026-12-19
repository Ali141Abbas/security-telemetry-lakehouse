"""Tests for the SQL runner's file discovery and ordering."""

from pipeline.run_sql import SQL_DIR, discover, table_name


def test_files_run_in_number_order():
    numbers = [int(p.name.split("_", 1)[0]) for p in discover()]
    assert numbers == sorted(numbers)
    assert numbers[0] == 0  # schemas are created first


def test_layer_filter_keeps_setup_and_that_layer_only():
    files = discover(layer="silver")
    assert files[0].name == "00_schemas.sql"
    assert all(p.parent.name == "silver" for p in files[1:])


def test_table_name_from_file():
    assert table_name(SQL_DIR / "silver" / "10_stg_events.sql") == "silver.stg_events"
    assert table_name(SQL_DIR / "00_schemas.sql") is None
