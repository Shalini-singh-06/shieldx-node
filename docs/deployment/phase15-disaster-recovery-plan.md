# Phase 15 — Disaster Recovery Plan

**Date:** 2026-12-21
**Status:** Defined in Terraform and scripts, **not exercised against AWS**.
**Companion documents:** [Disaster recovery](disaster-recovery.md) (operational detail),
[Backup and restore](backup-restore.md) (restore procedures),
[AWS production](aws-production.md) (topology).

> This plan consolidates the Phase 14 DR design and adds the Phase 15 findings that change recovery
> behaviour. It does not claim that any recovery objective has been measured. Every RTO/RPO value
> below is a **target**, and the local rehearsals described in §7 are the only execution evidence
> that exists today.

---

## 1. Recovery objectives

| Objective | Target | Mechanism | Evidence status |
| --- | --- | --- | --- |
| RPO — PostgreSQL | ≤ 15 min | RDS automated backups + PITR, Multi-AZ | UNVERIFIED (no AWS) |
| RPO — PostgreSQL, snapshot-only | ≤ 24 h | Cross-region AWS Backup copy, nightly logical dump | UNVERIFIED |
| RPO — security events | ≤ 48 h of loss possible | Kinesis retention only; not backed up | Design limitation |
| RPO — configuration/secrets | 0 (regenerated) | Secrets Manager recreated; policy republished from DB | UNVERIFIED |
| RTO — single AZ / task | < 1 min | Multi-AZ RDS, 2+ Redis nodes, ECS replacement | UNVERIFIED |
| RTO — single service regression | ≤ 15 min | ECS circuit breaker + `rollback-service.sh` | Script reviewed, not run in AWS |
| RTO — Redis loss | ≤ 5 min | Rebuild cache; policy reloads from control API | Local behaviour verified (see §7) |
| RTO — control-plane outage | 0 for cached traffic; ≤ 15 min for writes | Gateway serves last-known-good policy | Local behaviour verified |
| RTO — event queue loss | ≤ 30 min | Stream recreated; processor restarts at `LATEST`/`TRIM_HORIZON` | Local restart verified, not AWS |
| RTO — full region loss, replica healthy | ≤ 4 h | Promote DR replica, re-apply stateless tier | UNVERIFIED |
| RTO — full region loss, snapshot only | ≤ 8 h | Restore cross-region backup, rebuild tier | UNVERIFIED |

**Data classification of losses.** Tenant control-plane data (organisations, websites, policies,
users, incidents) is the only irreplaceable data. Security events are high-volume telemetry; losing
a window degrades investigation quality but does not corrupt tenant configuration. Redis is never a
source of truth and is never restored.

---

## 2. Assets and dependencies

| Asset | Store | Backup | Restore path |
| --- | --- | --- | --- |
| Identity, tenancy, policies, incidents | RDS PostgreSQL 16 | RDS PITR (30 d), AWS Backup (35 d), nightly `pg_dump` (365 d prod) | PITR / snapshot / logical dump |
| Security events (hot) | Kinesis (48 h) or Redis Streams (local) | None | Re-ingest from gateways if retained upstream; otherwise lost |
| Security events (cold) | PostgreSQL `security_events` | Covered by RDS backups | Same as RDS |
| Gateway policy snapshot | Redis + control API | None | Republished on control-API start / policy change |
| Abuse counters, dedup keys | Redis | None | Rebuilt empty; temporary loss of rate-limit precision |
| Secrets (DB, ingest token, session key, AI token) | Secrets Manager | None | Regenerate; all services redeployed |
| Container images + SBOM | ECR / S3 | Versioned, not cross-region replicated | Rebuild from source |
| Terraform state | S3 with versioning + SSE-KMS | Versioned | Previous state version |

**Dependency order for recovery:** KMS → secrets → PostgreSQL → Redis → Kinesis → control API →
event processor → gateway → dashboard → AI service. The gateway can start before the control API
and will serve an empty/deny-by-default policy until the first snapshot arrives, so it is deliberately
started after the control plane in a cold recovery.

---

## 3. Failure matrix

| # | Failure | Detection | Automatic response | Manual action | Expected impact |
| --- | --- | --- | --- | --- | --- |
| F1 | Single ECS task dies | ALB unhealthy target, ECS service events | ECS replaces task | None | None if replicas ≥ 2 |
| F2 | Single AZ loss | Multi-AZ alarms, AZ health | RDS failover, Redis failover, ECS reschedules | Confirm capacity in remaining AZs | Brief 5xx during failover |
| F3 | Bad deployment | Smoke test failure, 5xx alarm | ECS circuit breaker rolls back | `rollback-service.sh` if circuit breaker does not fire | Failed revision only |
| F4 | Redis unavailable | Gateway readiness 503, ingest errors, processor crash (S-04) | Gateway degrades to per-instance counters; **processor does not survive** | Restart processor after Redis returns; expect slow drain (S-09) | Stale rate limits; stale dashboards |
| F5 | Control API unavailable | ALB target 5xx, gateway `upstream_unavailable` | Gateway serves cached policy | Restore task/service; no DB action | Read-only edge traffic continues; writes fail |
| F6 | Event queue (Kinesis) impaired | Iterator age alarm > 5 min | None | Scale shards / restart processor | Event lag; no tenant data loss |
| F7 | Event processor crash loop | ECS restarts, iterator age | ECS restarts | Fix dependency, then restart; expect backlog | Event lag; correlation delayed |
| F8 | AI provider outage | `/readyz` degraded | Local deterministic rules continue | None | Analysis quality reduced |
| F9 | RDS instance failure | RDS events, connection errors | Multi-AZ failover | Verify connections, run smoke tests | 1–3 min write outage |
| F10 | RDS data corruption / bad migration | Integrity alerts, failed smoke tests | None | PITR into new instance, repoint secret, redeploy | Data loss to chosen timestamp |
| F11 | Region loss | Regional health, AWS status | None | Full DR cutover (§5.4) | Up to target RTO/RPO |
| F12 | Secret compromise | Audit/anomaly | None | Rotate secret, redeploy all consumers | Brief forced re-auth |

---

## 4. Verified local failure behaviour (Phase 15)

These were exercised on the local host on 2026-12-21. They validate **code behaviour**, not AWS
orchestration.

| Scenario | Observed | Implication |
| --- | --- | --- |
| Redis stopped, gateway running | Gateway kept serving cached policy; `/readyz` returned 503; requests still 200 | Policy cache is genuinely independent of Redis |
| Control API stopped, gateway running | `/api/*` returned 502 `upstream_unavailable` | Gateway fails closed for upstream calls |
| AI service unreachable | Readiness 200 with `degraded` status | AI is correctly optional |
| Redis stopped, event processor running | Processor exited with `MaxRetriesPerRequestError`; required manual restart | **S-04: not self-healing** |
| Processor restarted against a 159k-entry backlog | Drained ~0.1–0.7 events/s with the blocking read on the shared connection | **S-09: recovery time unbounded** |
| Direct `processEvent` (no bus) | 17–48 ms per event | Persistence itself is fast; the bus loop is the bottleneck |
| Ingest during Redis outage | HTTP 500 `INTERNAL_ERROR` | **S-05: callers cannot distinguish retryable outage** |
| Processor restart with empty stream | Healthy, group recreated, pending 0 | Clean restart path works |
| Gateway with challenge secret unset | CHALLENGE requests fail open | **S-07: DR-time configuration trap** |

Not exercised locally: PostgreSQL PITR, logical dump restore, Redis failover, Kinesis recovery,
multi-instance gateway, cross-region promotion.

---

## 5. Procedures

### 5.1 Single service rollback

```bash
scripts/aws/rollback-service.sh --environment production --service <name>
scripts/aws/wait-for-services.sh --environment production
scripts/aws/smoke-test.sh --api-url ... --app-url ... --gateway-url ...
```

Rollback does **not** revert migrations. If the failed release included a destructive migration,
use §5.5 instead.

### 5.2 Redis loss

1. Confirm ElastiCache event and that the replication group is failing over.
2. Do **not** restore Redis from snapshot; start empty.
3. Restart the event processor explicitly — it will not recover on its own (S-04):
   `aws ecs update-service --cluster <cluster> --service event-processor --force-new-deployment`.
4. Verify the control API republished the policy: gateway `/health/policy` shows a non-zero version.
5. Verify gateway `/readyz` returns 200.
6. Expect the processor to drain slowly (S-09). Check iterator age/stream lag before declaring
   recovery; a 100k backlog can take hours at current throughput.
7. If the backlog is unacceptable, declare an event-loss window and reset the consumer to `LATEST`
   with incident-commander approval, documenting the discarded range.

### 5.3 Control-plane outage

1. Gateway continues to serve cached policy; verify `/readyz` is 200 and policy version is stale but
   non-zero.
2. Restore the control API task/service. No database action unless the outage was data-related.
3. After recovery, confirm the gateway snapshot version advanced and all tenants' policies are
   present.
4. During the outage, policy changes are impossible; communicate that to support.

### 5.4 Full region loss (DR cutover)

Follow [Disaster recovery §4](disaster-recovery.md#4-primary-region-loss-full-cutover)
exactly. Phase 15 additions:

- **Before promotion**, record the last event ID / Kinesis sequence number so the event-loss window
  can be stated precisely in the post-incident report.
- **After promotion**, re-run `bootstrap-database.sh`; the DR secret is region-specific. Verify
  `shieldx_app` is `NOSUPERUSER NOBYPASSRLS`.
- **Recreate `GATEWAY_ABUSE_CHALLENGE_SECRET`** in the DR region. If it is omitted, CHALLENGE fails
  open (S-07) and the edge silently loses a control.
- **Set `GATEWAY_TRUSTED_INFRASTRUCTURE`** to the DR ALB subnet CIDRs. Copying the primary value can
  either break client-IP resolution or trust the wrong network.
- **Rebuild the stateless tier from a separate Terraform state** (`production-dr`), never by
  re-applying the primary state with a changed region.
- **Expect event loss**: new Kinesis stream, processor resumes at `LATEST`.
- **Run the smoke test** plus the S-01 regression (`Host: 127.0.0.1` on the public listener → 404)
  before shifting DNS.

### 5.5 Database corruption / bad migration

1. Freeze writes and deployments.
2. Identify the recovery timestamp (UTC) immediately before the damaging change.
3. PITR into a **new** instance; never restore in place.
4. Repoint the `shieldx-production/database` secret; redeploy control API and event processor.
5. Re-run `bootstrap-database.sh` so the app role password matches.
6. Run `npx prisma migrate status`; reconcile any migration recorded in `_prisma_migrations` but
   absent from the restored schema.
7. Smoke test tenant isolation before deleting the damaged instance.
8. Record the data-loss window.

### 5.6 Secret compromise

1. Rotate in Secrets Manager: session signing key, ingest token, DB app password, AI internal token.
2. Force new task deployments for every consumer; sessions invalidate automatically when the signing
   key changes.
3. Revoke the old DB password in PostgreSQL after all tasks are healthy.
4. Rotate the event ingest token at gateways **before** the control API to avoid a 401 gap, or accept
   a short gap and monitor ingest 401s.
5. Search logs for use of the old credential and open a security incident.

---

## 6. Backup verification schedule

| Check | Frequency | Command / signal | Owner |
| --- | --- | --- | --- |
| AWS Backup job succeeded | Daily | `aws backup list-recovery-points-by-backup-vault ...` | Platform |
| Logical dump object exists and is non-zero | Daily | `aws s3 ls .../logical/production/` | Platform |
| PITR window covers target | Weekly | `aws rds describe-db-instances --query '...LatestRestorableTime'` | DBA |
| Restore drill into scratch DB | Monthly (staging), quarterly (prod data) | [Backup and restore](backup-restore.md) | DBA + Platform |
| DR replica lag | Continuous | `StatusInfos` / CloudWatch `ReplicaLag` | Platform |
| RLS after restore | Every drill | Connect as `shieldx_app`, attempt cross-tenant read | Security |

A backup is only counted as valid after a restore drill. Until the first drill passes, treat RPO as
**unknown** rather than 15 minutes.

---

## 7. Rehearsal log

| Date | Scenario | Environment | Result |
| --- | --- | --- | --- |
| 2026-12-21 | Redis stop/start, gateway | Local | Pass — cached policy, 503 readiness |
| 2026-12-21 | Control API stop, gateway | Local | Pass — 502 `upstream_unavailable` |
| 2026-12-21 | AI service stop | Local | Pass — `degraded`, 200 readiness |
| 2026-12-21 | Redis stop, event processor | Local | **Fail** — process exit, manual restart |
| 2026-12-21 | Processor restart over backlog | Local | **Fail** — 0.1–0.7 events/s |
| — | PostgreSQL PITR restore | AWS | Not run |
| — | Logical dump restore | Any | Not run |
| — | Region cutover / replica promotion | AWS | Not run |
| — | RDS Multi-AZ failover | AWS | Not run |
| — | Gateway multi-instance failover | AWS | Not run |

**DR readiness verdict: NOT PROVEN.** The design is coherent and the stateless tier degrades
gracefully, but the two confirmed pipeline defects (S-04, S-09) would turn a routine Redis event into
a multi-hour telemetry outage, and no data-layer restore has ever been executed.

---

## 8. Gaps that must close before relying on this plan

1. **S-04** — event processor must survive Redis loss and reconnect.
2. **S-09** — recovery throughput must be raised by orders of magnitude; a bounded backlog drain
   target (e.g. 100k events in < 15 min) should be an acceptance test.
3. **S-05** — 503 + `Retry-After` so gateways back off instead of dropping.
4. **S-07** — require the challenge secret in production so a DR rebuild cannot silently fail open.
5. **Backup restore drill** — one successful PITR and one logical restore, with recorded durations.
6. **DR replica lag alarm** and a documented promotion decision tree.
7. **DNS failover** — the module has no Route 53 failover record; cutover depends on operator action
   and TTLs. Decide whether to add a failover record set.
8. **Kinesis retention** — 48 h is the only buffer. Confirm that is an accepted event-loss window or
   add Firehose archival to S3.
9. **Secrets rotation** — currently manual and undocumented per-secret; add a rotation runbook.
10. **Runbook drift** — DR steps reference commands that have never been executed; rehearse them in
    staging and correct the scripts.
