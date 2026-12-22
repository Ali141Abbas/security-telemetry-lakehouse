# Running the lakehouse on Amazon RDS

The same code runs locally and on Amazon RDS for PostgreSQL. Only `.env` changes.
This guide sets up a small RDS instance with secure defaults, loads the
lakehouse into it, and points the dashboard at it. Expect about 30 minutes.

> **Cost.** AWS accounts opened on or after 15 July 2025 get the Free plan:
> up to $200 in credits and up to 6 months free, with `db.t4g.micro` and
> `db.t3.micro` RDS instances included. Older accounts follow the Legacy Free
> Tier (12 months of select instances). Either way, **set a budget alert first**
> (step 1) and **delete the instance when you're done** (step 9).
> Details: [aws.amazon.com/rds/free](https://aws.amazon.com/rds/free/).

## Security model

| Concern | What this guide does |
|---|---|
| Who can reach the database | Security group allows port 5432 **from your IP only** (`/32`), nothing else |
| Data in transit | RDS for PostgreSQL 15+ forces TLS (`rds.force_ssl = 1`); the client uses `verify-full` with the AWS CA bundle, so a fake server is refused |
| Data at rest | Storage encryption on (AWS-managed KMS key) |
| Credentials | Master password used **only** to create roles; the pipeline and dashboard get their own least-privilege roles; all passwords live in a git-ignored `.env` |
| Blast radius | Pipeline role is not a superuser and owns one database; dashboard role is read-only with a 15 s statement timeout |
| AWS account | Day-to-day work from an IAM user or IAM Identity Center user with MFA, never the root user |

`ingestion/db.py` refuses to connect to a non-local host unless `PGSSLMODE` is
`require`, `verify-ca` or `verify-full`, so a missing TLS setting fails loudly
instead of silently sending passwords in clear text.

## 1. Prepare the AWS account

1. Sign in as an IAM (or Identity Center) user with MFA turned on, not as root.
2. **Billing → Budgets → Create budget → Zero spend budget** (or a monthly budget of a few dollars) with your email. You'll get an alert before any charge.
3. Pick one region close to you (for example `us-east-1`) and use it for every step.

## 2. Create the instance

**RDS → Databases → Create database**

| Setting | Value |
|---|---|
| Creation method | Standard create |
| Engine | PostgreSQL, version **16.x** (matches local and CI) |
| Template | **Free tier** (or Sandbox, depending on the console) |
| Deployment | Single-AZ |
| DB instance identifier | `lakehouse-db` |
| Master username | `lakehouse_admin` |
| Credentials | Self managed; generate a long random password and store it in your password manager |
| Instance class | `db.t4g.micro` |
| Storage | gp3, 20 GiB, **storage autoscaling off** (keeps costs predictable) |
| Compute resource | Don't connect to an EC2 instance |
| Public access | **Yes**, so your laptop can connect (locked down by the security group below) |
| VPC security group | Create new: `lakehouse-db-sg` |
| Database authentication | Password authentication |
| Initial database name (Additional configuration) | `lakehouse` |
| Encryption | **Enable encryption** (default AWS key) |
| Backups | 1 day retention is enough |
| Deletion protection | Optional; turn it off before step 9 |

Wait until the status is **Available**, then copy the **Endpoint** from the
Connectivity tab (`lakehouse-db.xxxxxxxx.<region>.rds.amazonaws.com`).

> **Why public access is acceptable here.** It only means the instance gets a
> public address. The security group still decides who can connect, and in the
> next step it allows exactly one IP. For a team or production setup you would
> keep the instance private and connect through a bastion host, AWS Client VPN or
> SSM Session Manager port forwarding.

## 3. Allow only your IP

**EC2 → Security Groups → `lakehouse-db-sg` → Edit inbound rules**

- Delete any rule that isn't yours.
- Add: Type **PostgreSQL**, Port **5432**, Source **My IP** (this fills in `x.x.x.x/32`).

Never use `0.0.0.0/0`. If your home IP changes, edit this rule again.

## 4. Download the AWS CA bundle

```bash
mkdir -p ~/.postgresql
curl -fsSL -o ~/.postgresql/rds-global-bundle.pem \
  https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
```

This lets the client check that it's really talking to your RDS instance
(`verify-full` checks both the certificate chain and the host name).

## 5. Create the roles (once, as the master user)

```bash
export RDS_HOST=lakehouse-db.xxxxxxxx.<region>.rds.amazonaws.com
export PGSSLMODE=verify-full PGSSLROOTCERT=~/.postgresql/rds-global-bundle.pem
PIPE_PW=$(python -c "import secrets; print(secrets.token_urlsafe(24))")
DASH_PW=$(python -c "import secrets; print(secrets.token_urlsafe(24))")

# psql prompts for the master password; it is never stored.
psql "host=$RDS_HOST dbname=lakehouse user=lakehouse_admin" -v ON_ERROR_STOP=1 \
     -v pw="$PIPE_PW" <<'SQL'
CREATE ROLE lakehouse LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'pw';
GRANT lakehouse TO lakehouse_admin;          -- RDS: lets the master hand over ownership
ALTER DATABASE lakehouse OWNER TO lakehouse;
SQL
echo "pipeline password: $PIPE_PW"; echo "dashboard password: $DASH_PW"
```

Put both passwords in `.env` (step 6). The dashboard role is created in step 7,
after the schemas exist.

## 6. Point `.env` at RDS

```dotenv
PGHOST=lakehouse-db.xxxxxxxx.<region>.rds.amazonaws.com
PGPORT=5432
PGDATABASE=lakehouse
PGUSER=lakehouse
PGPASSWORD=<pipeline password>
PGSSLMODE=verify-full
PGSSLROOTCERT=/home/<you>/.postgresql/rds-global-bundle.pem

DASHBOARD_PGUSER=lakehouse_dashboard
DASHBOARD_PGPASSWORD=<dashboard password>
```

Then `chmod 600 .env`. It is git-ignored; never commit it.

## 7. Build the lakehouse and lock it down

```bash
python -m pipeline.run_all --skip-tests        # download → bronze → silver → gold

# Least-privilege roles (master user again; prompts for its password)
psql "host=$RDS_HOST dbname=lakehouse user=lakehouse_admin" \
     -v pipeline_user=lakehouse -v dashboard_password="$DASH_PW" \
     -f sql/admin/roles.sql
```

The tests normally refuse to run against a remote database, because some of
them insert and delete fixture rows. On this throwaway instance it's fine to
prove the RDS setup works:

```bash
LAKEHOUSE_ALLOW_REMOTE_TESTS=1 python -m pytest -q
```

## 8. Run the dashboard against RDS

```bash
streamlit run dashboard/app.py
```

The dashboard still listens on `127.0.0.1` only and connects as the read-only
`lakehouse_dashboard` role over verified TLS. Nothing about it is exposed to
the internet; only your laptop talks to RDS.

## 9. Clean up

When you've taken your screenshots:

1. RDS → Databases → `lakehouse-db` → Actions → **Delete** (turn off deletion
   protection first if you enabled it). You can skip the final snapshot; the
   whole lakehouse rebuilds from source in seconds.
2. EC2 → Security Groups → delete `lakehouse-db-sg`.
3. Remove the RDS values from `.env` (or restore the local ones).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `PGHOST=… is remote but PGSSLMODE=prefer` | `PGSSLMODE` isn't `require`, `verify-ca` or `verify-full`. Set `verify-full`. |
| `certificate verify failed` | `PGSSLROOTCERT` doesn't point at `global-bundle.pem`, or `PGHOST` isn't the exact endpoint name. |
| Connection times out | Your IP changed or the security group rule is missing; redo step 3. |
| `permission denied for database` during `ALTER DATABASE … OWNER` | The `GRANT lakehouse TO lakehouse_admin` line didn't run. |
| Tests all skipped | Expected against RDS unless `LAKEHOUSE_ALLOW_REMOTE_TESTS=1` is set. |
