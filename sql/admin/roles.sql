-- Least-privilege roles for the lakehouse. Run once as an admin user (the RDS
-- master user or the local superuser), NOT by the pipeline:
--
--   psql -v pipeline_user=lakehouse \
--        -v dashboard_password="$DASHBOARD_PGPASSWORD" \
--        -f sql/admin/roles.sql
--
-- Roles:
--   <pipeline_user>       owns bronze/silver/gold and rebuilds them (read/write)
--   lakehouse_reader      NOLOGIN group: SELECT only, no writes, no DDL
--   lakehouse_dashboard   LOGIN, member of lakehouse_reader, read-only sessions,
--                         15 s statement timeout, 10 connections max
--
-- This file is not numbered, so pipeline/run_sql.py never runs it.

\set ON_ERROR_STOP on

-- Nobody gets anything by default.
REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Reader group.
SELECT 'CREATE ROLE lakehouse_reader NOLOGIN'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lakehouse_reader') \gexec

-- Dashboard login.
SELECT 'CREATE ROLE lakehouse_dashboard LOGIN'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lakehouse_dashboard') \gexec
ALTER ROLE lakehouse_dashboard WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT
    CONNECTION LIMIT 10 PASSWORD :'dashboard_password';
GRANT lakehouse_reader TO lakehouse_dashboard;
ALTER ROLE lakehouse_dashboard SET default_transaction_read_only = on;
ALTER ROLE lakehouse_dashboard SET statement_timeout = '15s';
ALTER ROLE lakehouse_dashboard SET idle_in_transaction_session_timeout = '30s';

GRANT CONNECT ON DATABASE :"DBNAME" TO :"pipeline_user", lakehouse_dashboard;

-- Read access. The dashboard's pipeline views still read bronze and silver;
-- the SOC views read gold only.
GRANT USAGE ON SCHEMA bronze, silver, gold TO lakehouse_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA bronze, silver, gold TO lakehouse_reader;

-- Tables are dropped and rebuilt on every run, so grant on future tables too.
ALTER DEFAULT PRIVILEGES FOR ROLE :"pipeline_user" IN SCHEMA bronze, silver, gold
    GRANT SELECT ON TABLES TO lakehouse_reader;
