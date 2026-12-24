-- Grant the Phase 3 runtime role access to a migrated ShieldX database.
--
-- Run this as the schema owner (the role that ran migrations), against the
-- application database. The runtime role must NOT be a superuser and must NOT
-- have BYPASSRLS; FORCE ROW LEVEL SECURITY does not constrain either.
--
-- Usage:
--   psql "$ADMIN_DATABASE_URL" -v app_role=shieldx_app -f scripts/grant-rls-role.sql

\if :{?app_role}
\else
  \set app_role shieldx_app
\endif

GRANT USAGE ON SCHEMA public TO :"app_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"app_role";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_role";
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_role";
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO :"app_role";
