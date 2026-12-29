#!/bin/sh
# Create the non-superuser application role used by the runtime services.
#
# The postgres image runs this script as POSTGRES_USER (the schema owner / admin
# role) on a fresh volume, before migrations. Prisma migrations keep running as
# the admin role; the control API and event processor must connect as this
# application role so PostgreSQL actually enforces row-level security.
#
# FORCE ROW LEVEL SECURITY does not constrain SUPERUSER or BYPASSRLS roles, so
# the runtime role is created with both attributes disabled.
set -eu

APP_USER="${POSTGRES_APP_USER:-shieldx_app}"
APP_PASSWORD="${POSTGRES_APP_PASSWORD:-shieldx_app_local_only}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${APP_USER}') THEN
    CREATE ROLE "${APP_USER}"
      LOGIN
      PASSWORD '${APP_PASSWORD}'
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      NOINHERIT
      NOBYPASSRLS;
  END IF;
END
\$\$;

GRANT USAGE ON SCHEMA public TO "${APP_USER}";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "${APP_USER}";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "${APP_USER}";
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "${APP_USER}";
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO "${APP_USER}";
SQL
