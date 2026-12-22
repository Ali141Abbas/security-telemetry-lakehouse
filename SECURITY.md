# Security

This project handles attack telemetry: command lines, account names, hosts and IP
addresses. A security project should not have insecure parts of its own, so
every component follows the controls below. Each one is backed by a test in
[`tests/test_security.py`](tests/test_security.py) or a database check.

## Threat model

| Asset | Threat | Control |
|---|---|---|
| Database credentials | Leaked through git, logs or the browser | Secrets only in git-ignored `.env`; never in code or connection strings; generic error messages in the UI |
| Warehouse data | Changed or deleted through the dashboard | Dashboard uses a **read-only role** (SELECT only, read-only sessions) |
| Database | Reached from the network | Local Postgres published on `127.0.0.1` only, SCRAM password auth; RDS restricted to your IP by security group |
| Data in transit | Sniffed or tampered with | Remote connections **refused without TLS**; `verify-full` with the AWS CA bundle recommended |
| Source data | Tampered dataset or redirected download | HTTPS only, host allowlist, no redirects followed, **SHA-256 pin per archive**, re-verified before loading |
| Loader host | Zip bomb or path traversal in an archive | Members streamed in memory (never extracted), size and compression-ratio caps |
| Database availability | Expensive queries from the dashboard | 15 s statement timeout and 10-connection limit on the dashboard role |
| Dashboard users | XSS from attacker-controlled log fields (command lines!) | All data in custom HTML is escaped; tables render as text |
| SQL | Injection | Every query is parameterised; the only dynamic identifier is quoted with `psycopg.sql.Identifier` |
| Dependencies | Known-vulnerable packages | `pip-audit` (`make audit`; no known vulnerabilities at last check); CI runs it in Phase 6 |
| Production data | Tests writing to it by accident | DB tests refuse a remote `PGHOST` unless explicitly allowed |

## Database roles (least privilege)

Created once by an admin with [`sql/admin/roles.sql`](sql/admin/roles.sql) (`make roles`):

| Role | Can | Cannot |
|---|---|---|
| `lakehouse` (pipeline) | Own and rebuild `bronze`, `silver`, `gold` | Create roles or databases |
| `lakehouse_reader` (group) | `SELECT` on the three schemas, including tables created later | Write, create, drop |
| `lakehouse_dashboard` (login) | Read through `lakehouse_reader` | Anything else: sessions are read-only, 15 s timeout, 10 connections max |

```bash
psql -v pipeline_user=lakehouse -v dashboard_password="$DASHBOARD_PGPASSWORD" -f sql/admin/roles.sql
```

## Running on Amazon RDS

- Security group: inbound 5432 from **your IP only**, never `0.0.0.0/0`.
- Leave "publicly accessible" off unless you need it from your laptop, and turn it off afterwards.
- `PGSSLMODE=verify-full` and `PGSSLROOTCERT` pointing at the
  [AWS RDS CA bundle](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html).
- `rds.force_ssl = 1` is the default on RDS for PostgreSQL 15+, so the server refuses plaintext too.
- Encryption at rest on, automated backups on, zero-spend budget alert on.

Step-by-step: [docs/aws-rds.md](docs/aws-rds.md).

## Continuous integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) rebuilds everything on every push.

- The workflow token is read-only (`permissions: contents: read`), and checkout doesn't leave it in `.git/config`.
- Every third-party action is pinned to a full commit SHA, so a moved tag can't change what runs. Dependabot proposes updates weekly.
- PostgreSQL is a disposable service container. The pipeline and dashboard passwords are random per run and masked in logs.
- The pipeline runs as a non-superuser that owns only its database, like on RDS, and `sql/admin/roles.sql` is applied before the tests.
- `LAKEHOUSE_STRICT_TESTS=1` turns every skipped test into a failure, so a broken database can't pass as green.
- `pip-audit --strict` runs on every push and every Monday, so newly published vulnerabilities show up even when the code hasn't changed.

## Accepted dependency risks

`pip-audit` fails the build on any known vulnerability, except the ones listed
here. Each has a reason and is reviewed when a fix ships or by the date shown.

| Advisory | Package | Why it's accepted | Review by |
|---|---|---|---|
| [GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) (CVE-2026-137940) | Pillow 13.0.0, pulled in by Streamlit | Crash in `ImageMath` when evaluating a crafted TIFF. The project never imports Pillow, opens images or accepts uploads, so the vulnerable code can't be reached. No fixed release exists yet. | When Pillow publishes a fix, or 2027-01-31 |

## Sharing the dashboard

The dashboard listens on `127.0.0.1` and has no login of its own. To share it, put
it behind an authenticating reverse proxy (or Streamlit Community Cloud with viewer
authentication) rather than binding it to `0.0.0.0`.

## Adding a dataset

```bash
python -m ingestion.download --print-hashes   # downloads and prints SHA-256 without enforcing
```

Review the archive, then paste its hash into `config/datasets.yaml`. Unpinned
datasets are refused by both the downloader and the loader.

## Reporting a problem

Please open a GitHub issue without exploit details, or contact the maintainer
through their GitHub profile.
