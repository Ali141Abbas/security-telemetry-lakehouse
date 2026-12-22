"""Security controls, tested. See SECURITY.md for the threat model."""

from __future__ import annotations

import subprocess
import tomllib
import zipfile
from pathlib import Path

import psycopg
import pytest
import yaml

from ingestion import db
from ingestion.download import UnsafeDownloadError, check_url, load_config, sha256_of, verify
from ingestion.load_bronze import UnsafeArchiveError, iter_archive

ROOT = db.REPO_ROOT


# ------------------------------------------------------------------ transport
def test_remote_database_without_tls_is_refused(monkeypatch):
    monkeypatch.setenv("PGHOST", "mydb.abc123.us-east-1.rds.amazonaws.com")
    monkeypatch.setenv("PGSSLMODE", "prefer")
    with pytest.raises(db.InsecureConnectionError):
        db.conninfo()


@pytest.mark.parametrize("mode", ["require", "verify-ca", "verify-full"])
def test_remote_database_with_tls_is_allowed(monkeypatch, mode):
    monkeypatch.setenv("PGHOST", "mydb.abc123.us-east-1.rds.amazonaws.com")
    monkeypatch.setenv("PGSSLMODE", mode)
    assert f"sslmode={mode}" in db.conninfo()


def test_password_never_in_connection_string(monkeypatch):
    monkeypatch.setenv("PGPASSWORD", "s3cret-value")
    monkeypatch.setenv("DASHBOARD_PGPASSWORD", "other-s3cret")
    assert "s3cret" not in db.conninfo() and "s3cret" not in db.conninfo("dashboard")


# ------------------------------------------------------------------ supply chain
@pytest.mark.parametrize("url", [
    "http://raw.githubusercontent.com/OTRF/x.zip",           # not HTTPS
    "https://evil.example.com/x.zip",                         # wrong host
    "https://raw.githubusercontent.com.evil.example/x.zip",   # look-alike host
    "file:///etc/passwd",
])
def test_downloads_only_from_allowed_https_hosts(url):
    with pytest.raises(UnsafeDownloadError):
        check_url(url, ["raw.githubusercontent.com"])


def test_every_dataset_is_pinned_by_sha256():
    for entry in load_config()["datasets"]:
        assert len(entry.get("sha256", "")) == 64, f"{entry['id']} has no SHA-256 pin"


def test_checksum_mismatch_is_refused_and_file_deleted(tmp_path: Path):
    f = tmp_path / "tampered.zip"
    f.write_bytes(b"not the real archive")
    with pytest.raises(UnsafeDownloadError):
        verify(f, "0" * 64)
    assert not f.exists()


def test_checksum_match_passes(tmp_path: Path):
    f = tmp_path / "ok.zip"
    f.write_bytes(b"hello")
    assert verify(f, sha256_of(f)) == sha256_of(f)


def test_zip_bomb_is_refused(tmp_path: Path):
    bomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("events.json", "0" * 5_000_000)  # compresses ~1000x
    with pytest.raises(UnsafeArchiveError):
        list(iter_archive(bomb))


def test_oversized_member_is_refused(tmp_path: Path):
    big = tmp_path / "big.zip"
    with zipfile.ZipFile(big, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("events.json", "x" * 2048)
    with pytest.raises(UnsafeArchiveError):
        list(iter_archive(big, max_bytes=1024))


# ------------------------------------------------------------------ secrets and exposure
def test_env_file_is_git_ignored():
    result = subprocess.run(["git", "check-ignore", "-q", ".env"], cwd=ROOT)
    assert result.returncode == 0


def test_env_example_holds_only_placeholders():
    for line in (ROOT / ".env.example").read_text().splitlines():
        if "PASSWORD=" in line and not line.startswith("#"):
            assert line.split("=", 1)[1].startswith("change-me"), line


def test_postgres_port_published_on_localhost_only():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    for port in compose["services"]["postgres"]["ports"]:
        assert port.startswith("127.0.0.1:"), port
    assert ":?" in compose["services"]["postgres"]["environment"]["POSTGRES_PASSWORD"]


def test_dashboard_listens_locally_and_hides_errors():
    cfg = tomllib.loads((ROOT / ".streamlit" / "config.toml").read_text())
    assert cfg["server"]["address"] == "127.0.0.1"
    assert cfg["server"]["enableXsrfProtection"] is True
    assert cfg["client"]["showErrorDetails"] == "none"


def test_dashboard_makes_no_third_party_requests():
    for path in (ROOT / "dashboard").rglob("*.py"):
        text = path.read_text()
        assert "fonts.googleapis" not in text and "@import url(" not in text, path


# ------------------------------------------------------------------ least privilege
@pytest.mark.db
def test_dashboard_role_cannot_write(conn):
    try:
        dash = db.connect("dashboard")
    except psycopg.OperationalError:
        pytest.skip("dashboard role not set up (run sql/admin/roles.sql)")
    with dash:
        assert dash.execute("SELECT count(*) FROM gold.dim_hosts").fetchone()[0] > 0
        for stmt in ("DELETE FROM gold.fct_logons", "CREATE TABLE gold.pwned (i int)",
                     "DROP TABLE gold.dim_hosts", "UPDATE gold.dim_users SET user_name = 'x'"):
            with pytest.raises(psycopg.Error):
                dash.execute(stmt)
            dash.rollback()


@pytest.mark.db
def test_dashboard_role_has_a_statement_timeout(conn):
    try:
        dash = db.connect("dashboard")
    except psycopg.OperationalError:
        pytest.skip("dashboard role not set up")
    with dash:
        assert dash.execute("SHOW statement_timeout").fetchone()[0] not in ("0", "")


# ------------------------------------------------------------------ CI and supply chain
def test_ci_actions_are_pinned_and_token_is_read_only():
    import re
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    assert yaml.safe_load(ci)["permissions"] == {"contents": "read"}
    for ref in re.findall(r"uses:\s*(\S+)", ci):
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), f"not pinned to a commit SHA: {ref}"
    for job in yaml.safe_load(ci)["jobs"].values():
        for step in job["steps"]:
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False


def test_every_ignored_vulnerability_is_documented():
    import re
    ignored = set(re.findall(r"--ignore-vuln ((?:GHSA|CVE|PYSEC)-[\w-]+)", (ROOT / ".github/workflows/ci.yml").read_text()))
    security_md = (ROOT / "SECURITY.md").read_text()
    for vuln in ignored:
        assert vuln in security_md, f"{vuln} is ignored in CI but not explained in SECURITY.md"
