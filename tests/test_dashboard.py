"""Dashboard tests: SOC page reads gold only, filters work, search is injection-safe,
and both pages render without errors."""

from __future__ import annotations

import ast
import re

import pytest

from ingestion.db import REPO_ROOT

SOC_QUERIES = REPO_ROOT / "dashboard" / "soc_queries.py"


def test_soc_queries_read_gold_only():
    sql = SOC_QUERIES.read_text()
    schemas = set(re.findall(r"\b(bronze|silver|gold)\.\w+", sql))
    assert schemas == {"gold"}, f"SOC page touches {schemas}"


def test_soc_queries_never_format_values_into_sql():
    """f-strings may only splice in the constant FILTER clause, never a variable value."""
    tree = ast.parse(SOC_QUERIES.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    names = {n.id for n in ast.walk(part.value) if isinstance(n, ast.Name)}
                    assert names <= {"FILTER"}, f"line {node.lineno} formats {names} into SQL"


@pytest.fixture(scope="module")
def sq(conn):
    from dashboard import soc_queries
    if not conn.execute("SELECT to_regclass('gold.mart_event_volume') IS NOT NULL").fetchone()[0]:
        pytest.skip("gold not built")
    return soc_queries


@pytest.fixture(scope="module")
def everything(sq):
    t, h = sq.filter_options()
    return t.technique_id.tolist(), h.host_id.tolist()


@pytest.mark.db
def test_headline_matches_gold(sq, everything, conn):
    h = sq.headline(*everything)
    assert h.events == conn.execute("SELECT count(*) FROM silver.stg_events").fetchone()[0]
    assert h.suspicious == conn.execute("SELECT count(*) FROM gold.mart_suspicious_commands").fetchone()[0]


@pytest.mark.db
def test_host_filter_narrows_every_view(sq, everything):
    techniques, hosts = everything
    one_host = hosts[:1]
    full, part = sq.headline(techniques, hosts), sq.headline(techniques, one_host)
    assert part.events < full.events and part.hosts == 1
    assert sq.event_volume(techniques, one_host).events.sum() == part.events


@pytest.mark.db
def test_technique_filter_narrows_every_view(sq, everything):
    _, hosts = everything
    h = sq.headline(["T1110"], hosts)
    assert h.techniques == 1 and h.bursts == 1
    assert set(sq.suspicious_commands(["T1110"], hosts).technique_id) <= {"T1110"}


@pytest.mark.db
def test_search_finds_and_treats_wildcards_literally(sq, everything):
    assert len(sq.suspicious_commands(*everything, search="lsass")) == 1
    assert len(sq.suspicious_commands(*everything, search="%")) == 0      # not "match everything"
    assert len(sq.suspicious_commands(*everything, search="1_flag")) == 1  # literal underscore matches
    assert len(sq.suspicious_commands(*everything, search="1xflag")) == 0  # but _ is not a wildcard


@pytest.mark.db
def test_search_is_injection_safe(sq, everything, conn):
    payload = "'; DROP TABLE gold.dim_hosts; --"
    assert len(sq.suspicious_commands(*everything, search=payload)) == 0
    assert conn.execute("SELECT to_regclass('gold.dim_hosts') IS NOT NULL").fetchone()[0]


@pytest.mark.db
@pytest.mark.parametrize("page", ["soc.py", "pipeline.py"])
def test_pages_render_without_errors(conn, page):
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(REPO_ROOT / "dashboard" / "views" / page), default_timeout=60)
    at.run()
    assert not at.exception, at.exception
    assert not at.error, [e.value for e in at.error]


# ------------------------------------------------------------------ untrusted text in the UI
def test_csv_download_neutralises_spreadsheet_formulas():
    import pandas as pd
    from dashboard.ui import safe_csv
    df = pd.DataFrame({"command_line": ["=cmd|' /C calc'!A0", "+1+1", "-enc AAAA", "@SUM(1)", "net user", None],
                       "n": [1, 2, 3, 4, 5, 6]})
    lines = safe_csv(df).decode().splitlines()[1:]
    assert lines[0].startswith("'=cmd") and lines[1].startswith("'+1+1") and lines[2].startswith("'-enc")
    assert lines[3].startswith("'@SUM") and lines[4].startswith("net user")


def test_command_lines_are_html_escaped_on_the_soc_page():
    # The page renders command lines inside raw HTML; every value must go through esc().
    src = (REPO_ROOT / "dashboard/views/soc.py").read_text()
    assert "esc(cmd[:CMD_SHOWN])" in src
    for field in ("r.severity", "r.host", "r.account", "r.lineage", "r.rules"):
        assert f"{{esc({field})}}" in src, field
