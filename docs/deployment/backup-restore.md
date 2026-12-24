# Backup and restore

ShieldX uses two independent backup layers. They protect different failure
modes and both must be exercised before a production launch is declared ready.

| Layer | What it protects | Where it lives | Retention |
| --- | --- | --- | --- |
| AWS Backup snapshots | Whole-instance recovery, point-in-time restore | AWS Backup vault (primary, plus DR copy when enabled) | 35 days (default) |
| RDS automated backups | Point-in-time recovery of PostgreSQL | RDS-managed | 30 days (default) |
| Logical `pg_dump` exports | Portable, schema-level recovery and restore drills | `s3://shieldx-<env>-backups-<account>/logical/` | 365 days production, 90 days staging |
| ElastiCache Redis snapshots | Cache rebuild only; Redis is not a source of truth | ElastiCache-managed | 7 days (default) |

Redis holds the gateway policy cache and abuse counters. Losing it degrades
behaviour temporarily but does not lose tenant data. It is never restored as
part of an application recovery.

> These procedures are documented and scripted but have not been executed
> against a live AWS account from this repository. Run at least one full
> restore drill into a scratch database before relying on them.

## How the backups are created

- **RDS**: `backup_retention_days = 30`, automated backups plus a final
  snapshot on deletion. `deletion_protection = true` in both environments.
- **AWS Backup**: a daily plan at `cron(0 5 * * ? *)` copies the RDS instance
  into the primary vault. When `enable_rds_dr_replica = true` a second rule at
  `cron(30 5 * * ? *)` copies the recovery point into the DR-region vault.
- **Logical dump**: `scripts/aws/backup-database.sh` runs `pg_dump` and uploads
  a gzipped plain-text dump with SSE-KMS to the backups bucket. Schedule this
  from EventBridge Scheduler or an operator cron, e.g. nightly:

  ```bash
  scripts/aws/backup-database.sh --environment production
  ```

  The dump uses `--no-owner --no-privileges` so it can be restored by the admin
  role in another environment without recreating application role names. RLS
  policies and grants are included in the schema.

## Verifying backups exist

```bash
# Recent AWS Backup recovery points
aws backup list-recovery-points-by-backup-vault \
  --backup-vault-name shieldx-production \
  --by-created-after "$(date -u -d '7 days ago' +%Y-%m-%dT%H:%M:%SZ)" \
  --query 'RecoveryPoints[].{Created:CreationDate,Status:Status,Resource:ResourceArn}' \
  --output table

# Logical dumps
aws s3 ls "s3://shieldx-production-backups-<account>/logical/production/" \
  --recursive --human-readable --summarize
```

A backup that exists but has never been restored is an assumption, not a
control. Treat a missing nightly object or a failed AWS Backup job as an
incident.

## Restore runbook: logical dump into a scratch database

Use this for restore drills, data-corruption recovery, or migrating to a new
cluster. It never touches production directly.

1. **Provision a scratch database.** Either a new RDS instance or a local
   PostgreSQL 16 container. It must be reachable from the operator host.
2. **Confirm the target.** Print the host and verify it is the scratch
   instance, not production:

   ```bash
   psql "postgresql://admin:...@scratch.example:5432/shieldx" -c 'select current_database(), inet_server_addr();'
   ```

3. **Restore.** The script refuses to run without `--confirm-restore`:

   ```bash
   scripts/aws/restore-database.sh \
     --s3-uri "s3://shieldx-production-backups-<account>/logical/production/shieldx-<timestamp>.sql.gz" \
     --target-url "postgresql://admin:...@scratch.example:5432/shieldx" \
     --confirm-restore
   ```

4. **Reconcile schema and roles.** The dump includes the schema, but a restored
   cluster still needs the runtime role and grants:

   ```bash
   scripts/aws/bootstrap-database.sh --environment production --dry-run   # inspect
   psql "$TARGET_URL" -v app_role=shieldx_app -f scripts/grant-rls-role.sql
   ```

5. **Validate.** At minimum check row counts against the source and that RLS is
   enforced when connecting as `shieldx_app`.

## Restore runbook: point-in-time into a new RDS instance

For recovery from corruption or an accidental destructive migration where the
logical dump is too old, use RDS point-in-time recovery (PITR):

1. Identify the target restore timestamp (UTC), just before the damaging event.
2. Restore into a **new** instance, never in place:
   ```bash
   aws rds restore-db-instance-to-point-in-time \
     --source-db-instance-identifier shieldx-production-postgres \
     --target-db-instance-identifier shieldx-production-postgres-restore \
     --restore-time 2026-01-15T09:30:00Z \
     --db-subnet-group-name <data-subnet-group> \
     --vpc-security-group-ids <app-sg> \
     --no-publicly-accessible
   ```
3. Wait for `available`, then point `DATABASE_URL` at the restored instance by
   updating the `shieldx-production/database` secret and redeploying the
   control API and event processor.
4. Re-run `scripts/aws/bootstrap-database.sh --environment production` so the
   `shieldx_app` role password matches the current secret.
5. Run the smoke tests and verify tenant isolation before removing the
   original instance.

## What is not covered

- **Kinesis events** are retained for 48 hours only and are not backed up.
  Events older than the retention window are unrecoverable by design.
- **Secrets Manager** values are not exported. If a secret is deleted, the
  application signing key and ingest token must be regenerated and all
  services redeployed.
- **S3 artifacts** (container images and SBOMs) are versioned but not replicated
  cross-region; rebuild images from source if the primary region is lost.

## Post-restore checklist

- [ ] `shieldx_app` role exists, is `NOSUPERUSER NOBYPASSRLS`, and can log in.
- [ ] Migrations are at the expected revision (`npx prisma migrate status`).
- [ ] RLS grants applied (`scripts/grant-rls-role.sql`).
- [ ] Control API health and auth guard return the expected status codes.
- [ ] Gateway `/readyz` reports the policy cache is populated.
- [ ] Smoke tests pass (`scripts/aws/smoke-test.sh`).
- [ ] Record the drill (date, source backup, target, duration, issues) in the
      operations log.
