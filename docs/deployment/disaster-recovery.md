# Disaster recovery

This document describes how ShieldX recovers from the loss of a region or a
critical managed service. It assumes the primary region is unavailable and the
remaining infrastructure cannot be trusted to serve traffic.

> The DR path is defined in Terraform (`dr.tf`) and scripted, but it has not
> been exercised against a live AWS account. Run a recovery drill before relying
> on it. Promotion is always a manual, reviewed action; there is no automatic
> failover.

## Recovery objectives

These are targets, not measured values. Validate them during the first drill.

| Objective | Target | Notes |
| --- | --- | --- |
| RPO (data loss) | ≤ 15 minutes | RDS automated backups / PITR; AWS Backup daily copy |
| RTO (service restored) | ≤ 4 hours | Requires pre-provisioned DR replica and a reviewed runbook |
| RTO (from snapshots only) | ≤ 8 hours | If the DR replica is unusable, restore from cross-region backup |

The logical `pg_dump` exports are nightly, so they are a fallback (RPO up to
24 hours), not the primary mechanism.

## What exists in the DR region

DR resources are created only when `enable_rds_dr_replica = true` (production
sets this in the deploy workflow):

- `aws_db_instance.dr_replica` — an encrypted cross-region read replica of the
  primary PostgreSQL instance.
- `aws_kms_key.dr` — a DR-region KMS key for the replica and DR backup vault.
- `aws_backup_vault.dr` — receives a daily copy of the RDS recovery point via
  the second AWS Backup rule.

The DR module deliberately does **not** create a second ECS cluster, ALB, WAF,
Redis cluster or Kinesis stream. Those are rebuilt by applying the environment
module to the DR region after the data layer is recovered. This keeps the DR
footprint and cost small at the price of a longer, operator-driven RTO.

## Failure scenarios

### 1. Single AZ or single task failure

No action. Multi-AZ RDS, two-plus Redis nodes, and ECS task replacement handle
this. Confirm via CloudWatch alarms and the ALB target health.

### 2. Single service or bad deployment

Use the service rollback path, not DR:

```bash
scripts/aws/rollback-service.sh --environment production --service <name>
scripts/aws/wait-for-services.sh --environment production
scripts/aws/smoke-test.sh --api-url ... --app-url ... --gateway-url ...
```

### 3. Primary region degradation (partial)

If the primary region is degraded but reachable:

1. Freeze deployments (disable the deploy workflow or pause `main`).
2. Fail over RDS to the Multi-AZ standby if not automatic.
3. Verify the read replica lag is near zero.
4. Watch the alarm dashboard before deciding whether a full regional cutover is
   required.

### 4. Primary region loss (full cutover)

This is the DR path. It requires an operator with production access.

**Step 1 — Declare and freeze.** Announce the incident, freeze deployments, and
record the last known good timestamp and image tag.

**Step 2 — Verify the replica.**

```bash
aws rds describe-db-instances \
  --region "$DR_REGION" \
  --db-instance-identifier shieldx-production-postgres-dr \
  --query 'DBInstances[0].{Status:DBInstanceStatus,Lag:StatusInfos}'
```

If the replica is healthy and lag is acceptable, continue. If not, skip to
the snapshot-only path below.

**Step 3 — Promote the replica.**

```bash
aws rds promote-read-replica \
  --region "$DR_REGION" \
  --db-instance-identifier shieldx-production-postgres-dr \
  --backup-retention-period 30
```

Wait until the instance is `available` and accepting connections.

**Step 4 — Rebuild the stateless tier in the DR region.** Apply the same module
with `aws_region = <dr_region>` into a **separate** state (for example
`production-dr/terraform.tfstate`), pointing the database at the promoted
instance. Do not reuse the primary state file. Provide a certificate and DNS for
the DR region. The Kubernetes-free ECS tier is recreated by this apply.

**Step 5 — Restore the runtime role.** The promoted replica carries the schema
and the `shieldx_app` role, but the password in Secrets Manager is
region-specific. Recreate the secret and re-run the bootstrap:

```bash
scripts/aws/bootstrap-database.sh --environment production --region "$DR_REGION"
```

**Step 6 — Rebuild cache and streams.** Redis is empty after rebuild; it
repopulates the policy cache from the control API within seconds. Kinesis is
new and empty; the event processor resumes from `LATEST`, so events during the
outage are lost (bounded by the 48-hour retention only if the stream survived —
in a region loss it does not).

**Step 7 — Shift traffic.** Update DNS to the DR ALB, or use a pre-created
failover record if one exists (the module does not create latency/failover
routing). TTLs must be low enough for the shift to be timely.

**Step 8 — Verify.** Run the smoke tests against the DR hostnames, confirm
tenant isolation, and check that the AI service and gateway reach the promoted
database.

### 5. Snapshot-only recovery (no usable replica)

1. Copy or restore the latest cross-region AWS Backup recovery point into the
   DR region:
   ```bash
   aws backup start-restore-job \
     --region "$DR_REGION" \
     --recovery-point-arn "<dr-vault-recovery-point-arn>" \
     --iam-role-arn "<backup-role-arn>" \
     --metadata file://rds-restore-metadata.json
   ```
   The metadata file must specify the target subnet group, security groups and
   instance class.
2. Continue from Step 4 above, restoring the logical dump into the new instance
   if point-in-time is insufficient.
3. Accept the larger RPO (up to 24 hours) and document the data loss window.

## Failback

Failback is not automated. Once the primary region is healthy:

1. Re-establish replication from the DR instance back to a fresh primary (RDS
   does not support reverse replication of a promoted replica directly; take a
   snapshot and restore, or rebuild from a logical dump).
2. Run a validation window in the DR region before cutting DNS back.
3. Decommission DR resources only after a full backup of the DR data exists.

## Communication and decision log

For every drill or real event record:

- Detection time, declaration time, cutover start and completion.
- Which path was taken (replica promotion vs. snapshot restore).
- Measured RPO and RTO against the targets above.
- Data loss window, if any.
- Follow-up items (DNS TTLs, missing alarms, runbook corrections).

## Known gaps

- **No multi-region active/active.** DNS-based failover is manual and depends on
  external DNS TTLs; there is no Route 53 failover or latency routing in the
  module.
- **DR ECS tier is not pre-provisioned.** Cold-start of the stateless tier adds
  to the RTO and requires an operator to run Terraform.
- **No Shield Advanced DDoS response team.** See `aws-production.md`.
- **DR replica is read-only until promoted.** It does not serve traffic before
  promotion, so a regional impairment with an intact but read-only replica still
  requires promotion.
- **Secrets are regional.** Every DR activation requires re-creating the
  database secret and re-running the role bootstrap.
