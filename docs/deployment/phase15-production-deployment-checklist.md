# Phase 15 — Production Deployment Checklist

**Date:** 2026-12-21
**Decision rule:** every **BLOCKER** must be closed and independently verified. A checked box with
"local only" evidence does not satisfy an AWS gate. Nothing is signed off by this document.

> **Current Go/No-Go: NO-GO.**
> Six blocking items remain open — S-01, S-02, S-03, S-04, S-05, S-07 — plus unproven cloud controls
> and container scanning. See §10.

---

## 1. How to use this checklist

- **BLOCKER** — must be closed before any production traffic.
- **GATE** — must be closed before handling real customer data at scale.
- **VERIFY** — evidence required in the release record (command output, screenshot, ticket).
- Each item records **where the evidence came from**: LOCAL (Phase 15 host), STATIC (source/Terraform
  review), or AWS (must be captured in the target account). Only AWS evidence satisfies an AWS gate.

---

## 2. Release identity

| Check | Status | Evidence |
| --- | --- | --- |
| Immutable image tag = git SHA to deploy | ☐ | ECR digest |
| All five images built from the same commit | ☐ | CI run |
| SBOM (SPDX) generated for each image | ☐ | S3 object list |
| Images signed (Cosign keyless) | ☐ | `cosign verify` output |
| Trivy report attached | ☐ | CI artifact |
| Terraform plan reviewed and saved | ☐ | Plan artifact |
| Change log / migration list reviewed | ☐ | PR |
| Rollback image revision recorded | ☐ | ECS task definition ARN |

---

## 3. Pre-flight (configuration and secrets)

| # | Check | Level | Status | Evidence |
| --- | --- | --- | --- | --- |
| 3.1 | `NODE_ENV=production` on all Node tasks | BLOCKER | ☐ | Task def |
| 3.2 | `GATEWAY_ABUSE_CHALLENGE_SECRET` set, ≥16 chars, from Secrets Manager | BLOCKER (S-07) | ☐ | Task def + `/readyz` |
| 3.3 | Event ingest token is not the repository default (`dev-only-insecure-event-ingest-token-change-me`) | BLOCKER | ☐ | Secret version |
| 3.4 | Session signing key is unique per environment and ≥32 bytes | BLOCKER | ☐ | Secret |
| 3.5 | DB URLs use `shieldx_app` (not admin) and `sslmode=require` | BLOCKER | ☐ | Secret |
| 3.6 | Redis uses TLS + AUTH; no plaintext endpoint | BLOCKER | ☐ | Replication group |
| 3.7 | `GATEWAY_TRUSTED_INFRASTRUCTURE` = ALB/VPC CIDRs only | GATE (S-08) | ☐ | Task def |
| 3.8 | `GATEWAY_ALLOW_PRIVATE_ORIGINS=false` | BLOCKER (S-06) | ☐ | Task def |
| 3.9 | `ENABLE_API_DOCS` unset/false in production | BLOCKER (S-02) | ☐ | Task def |
| 3.10 | AI provider = deterministic local, or external with redaction and no tools | GATE | ☐ | Config |
| 3.11 | No secret in env vars, image layers or repository | BLOCKER | ☐ | Scan report |
| 3.12 | All config validated at startup (no process serving with invalid config) | BLOCKER | ☐ | Logs |

---

## 4. Security gates

| # | Gate | Level | Status | Evidence |
| --- | --- | --- | --- | --- |
| 4.1 | S-01 — public listener rejects internal `Host`; `/internal/*` not routable and authenticated | BLOCKER | ☐ | Regression test + ALB rule |
| 4.2 | S-02 — `/api/docs*` returns 404/403 in production and is blocked at ALB/WAF | BLOCKER | ☐ | curl 404 |
| 4.3 | S-03 — global rate limit active on control API; 429 + `Retry-After` under burst | BLOCKER | ☐ | Load test |
| 4.4 | S-04 — processor survives Redis loss and reconnects without manual restart | BLOCKER | ☐ | Chaos test |
| 4.5 | S-05 — ingest returns 503 + `Retry-After` on dependency outage | BLOCKER | ☐ | curl during outage |
| 4.6 | S-06 — control API rejects private/link-local origin hostnames at write time | GATE | ☐ | API test |
| 4.7 | S-07 — challenge never fails open; `challenge_unavailable` alarm wired | BLOCKER | ☑ (local) | Non-dev startup fails without secret; gateway emits `challenge_unavailable`, Terraform alarm defined |
| 4.8 | S-08 — spoofed `X-Forwarded-For` does not reset abuse counters in AWS | GATE | ☐ | Spoof test |
| 4.9 | S-09 — backlog drains at an agreed rate; recovery time measured | GATE | ☑ (local) | Local bench: 1,000-event backlog drained at ~182 events/s and left `pending=0`; repeat in staging |
| 4.10 | S-10 — no high/critical advisory in runtime dependencies, or signed exception | GATE | ☐ | Swagger chain patched; 4 Prisma-CLI-only highs await signed acceptance |
| 4.11 | S-11 — ingest limit semantics decided and documented | GATE | ☑ (local) | Events/min semantics documented in `.env.example`; 429 + `Retry-After` verified |
| 4.12 | S-12 — app-security alarms wired to paging | GATE | ☑ (local) | Six signals + CloudWatch filters/alarms defined; SNS delivery still to prove in AWS |
| 4.13 | WAF managed rules count/block reviewed; false-positive baseline captured | GATE | ☐ | WAF logs |
| 4.14 | WAF logs redact `authorization` and `cookie` | BLOCKER | ☐ | Log config |
| 4.15 | Tenant isolation smoke test (cross-tenant read/write 403) | BLOCKER | ☐ | Test output |
| 4.16 | CSRF, MFA, lockout verified in the deployed environment | BLOCKER | ☐ | Test output |
| 4.17 | Container scan: no unfixed CRITICAL; HIGH triaged | BLOCKER | ☐ | Trivy |
| 4.18 | Image signature verified by the deploying role | GATE | ☐ | `cosign verify` |
| 4.19 | No wildcard IAM action/resource on task roles | BLOCKER | ☐ | IAM review |
| 4.20 | RDS/Redis/Kinesis not publicly accessible | BLOCKER | ☐ | Terraform/console |

---

## 5. Data and backup gates

| # | Gate | Level | Status | Evidence |
| --- | --- | --- | --- | --- |
| 5.1 | RDS Multi-AZ enabled | BLOCKER | ☐ | Console |
| 5.2 | Automated backups ≥ 30 d, deletion protection on | BLOCKER | ☐ | Console |
| 5.3 | AWS Backup daily plan succeeded at least once | BLOCKER | ☐ | Recovery point |
| 5.4 | Cross-region DR copy + replica created | GATE | ☐ | DR vault |
| 5.5 | PITR restore drill into scratch DB, duration recorded | BLOCKER | ☐ | Drill log |
| 5.6 | Logical dump restore drill passed; RLS enforced after restore | BLOCKER | ☐ | Drill log |
| 5.7 | `shieldx_app` is `NOSUPERUSER NOBYPASSRLS` | BLOCKER | ☐ | `\du` |
| 5.8 | Migrations applied before traffic shift; status clean | BLOCKER | ☐ | Pipeline log |
| 5.9 | Migration is backward compatible for one release | BLOCKER | ☐ | Review |
| 5.10 | DR replica lag alarm configured | GATE | ☐ | Alarm |

---

## 6. Observability gates

| # | Gate | Level | Status | Evidence |
| --- | --- | --- | --- | --- |
| 6.1 | ALB 5xx, unhealthy target, latency alarms | BLOCKER | ☐ | Alarm list |
| 6.2 | RDS CPU/storage/connections alarms | BLOCKER | ☐ | Alarm list |
| 6.3 | Redis CPU/eviction alarms | GATE | ☐ | Alarm list |
| 6.4 | Kinesis iterator-age alarm | BLOCKER | ☐ | Alarm list |
| 6.5 | Consumer lag / processor restart alarm | GATE (S-12) | ☑ (terraform) | `EventProcessorLag` filter/alarm defined; `consumer_lag` logged locally every 30 s; verify in AWS |
| 6.6 | Auth failure / lockout spike alarm | GATE (S-12) | ☑ (terraform) | `AuthFailures` + `AuthLockouts` filters/alarms defined; local signal verified; verify in AWS |
| 6.7 | WAF block spike + `challenge_unavailable` alarm | GATE (S-12) | ☑ (terraform) | `WAFBlocks` + `ChallengeUnavailable` filters/alarms defined; verify in AWS |
| 6.8 | Ingest 5xx alarm | GATE (S-12) | ☑ (terraform) | `Ingest5xx` filter/alarm defined; verify in AWS |
| 6.9 | SNS subscription reaches a human/pager (not just email) | BLOCKER | ☐ | Test notification |
| 6.10 | Log retention meets policy; export path tested | GATE | ☐ | Log group |
| 6.11 | Traces visible for control API, processor, AI | GATE | ☐ | X-Ray |
| 6.12 | Gateway decision logs searchable by request ID | GATE | ☐ | Log query |

---

## 7. Deploy procedure

1. Confirm staging passed with the same image tag and the same migrations.
2. Approve the protected `production` GitHub environment.
3. Confirm the workflow order: build → scan → SBOM → sign → push → Terraform → **migrate** →
   rollout → smoke.
4. Watch ECS deployment circuit breakers; do not cancel a rollout mid-flight.
5. If any service fails to stabilise, the workflow must roll back that service to the previous task
   definition.
6. Run the public smoke test:

   ```bash
   scripts/aws/smoke-test.sh \
     --api-url https://api.<domain> \
     --app-url https://app.<domain> \
     --gateway-url https://edge.<domain>
   ```

7. Run the extended post-deploy checks (§8) before declaring success.

---

## 8. Post-deploy smoke and verification

| Check | Expected | Level |
| --- | --- | --- |
| `GET /health/ready` (API) | 200 | BLOCKER |
| `GET /health/live` (API) | 200 | BLOCKER |
| `GET /api/v1/organizations` unauthenticated | 401 | BLOCKER |
| `GET /api/docs` | 404/403 | BLOCKER |
| Dashboard `/` | 200, assets load | BLOCKER |
| Gateway `/readyz` | 200 | BLOCKER |
| Gateway `/health/policy` | non-zero version | BLOCKER |
| Gateway with unknown `Host` | 404 | BLOCKER |
| Gateway `Host: 127.0.0.1` | 404 (S-01 regression) | BLOCKER |
| WAF benign payload (`SELECT the best plan`) | 200 | GATE |
| WAF SQLi payload | 403 | BLOCKER |
| Login → session → `/auth/me` | 200 | BLOCKER |
| CSRF missing on unsafe method | 403 | BLOCKER |
| Cross-tenant read | 403 | BLOCKER |
| Ingest valid batch | 202 | BLOCKER |
| Duplicate batch | `accepted:0` | GATE |
| Event visible in dashboard/DB | within SLO | GATE |
| AI analysis (local provider) | 200, `simulated=true` | GATE |
| CloudWatch: no new alarms in 30 min | clean | BLOCKER |
| Error rate at baseline for 30 min | clean | BLOCKER |

---

## 9. Rollback

**Trigger:** smoke failure, sustained 5xx, error-rate spike, tenant-isolation failure, or an
unexpected security regression.

```bash
scripts/aws/rollback-service.sh --environment production --service <name>
scripts/aws/wait-for-services.sh --environment production
scripts/aws/smoke-test.sh --api-url ... --app-url ... --gateway-url ...
```

- Rollback is per service; roll back the failed service first, then any dependent service only if
  its contract changed.
- Migrations are **not** rolled back. If the release contained a destructive migration, stop and use
  the DR plan (§5.5) instead of a code rollback.
- After rollback, confirm the previous image digest is running and re-check the §8 table.
- Record the incident and open a review; a rollback is a SEV-2 minimum.

---

## 10. Go/No-Go summary

| Area | Verdict | Reason |
| --- | --- | --- |
| Authentication / session / MFA | PASS (LOCAL) | Phase 15 tests passed; re-verify in staging |
| Authorization / tenancy / RLS | PASS (LOCAL) | Cross-tenant 403, RLS forced |
| Injection (SQLi/XSS) | PASS (LOCAL) | No exploit found |
| Gateway WAF / smuggling | PASS (LOCAL) with exception | S-01 internal listener |
| API abuse resistance | PASS (LOCAL) | S-03 global limit + 429/`Retry-After` verified; staging load test still required |
| Exposure management | PASS (LOCAL) | S-01 internal token, S-02 docs opt-in verified locally |
| Operational resilience | PASS (LOCAL) | S-04 Redis-loss survival, S-09 backlog drain verified locally |
| Dependency posture | CONDITIONAL | S-10: runtime advisories patched; 4 Prisma-CLI-only highs await signed acceptance |
| Backup / DR | **UNPROVEN** | No AWS restore drill |
| Container / supply chain | **UNPROVEN** | Docker absent locally; CI defined |
| Cloud network / IAM / WAF | **UNPROVEN** | No AWS access |
| Observability / paging | **PARTIAL** | S-12 signals + CloudWatch filters/alarms defined; SNS delivery unverified |
| **Production readiness** | **NO-GO** | Blockers open |

### Blocking items to close before a re-run of this checklist

1. **S-10 sign-off** — either schedule the Prisma 7 migration or obtain written owner acceptance for the 4 CLI-only highs (expiry 2027-03-31).
2. **Container scan + SBOM + signature verification** in a real CI run.
3. **PITR and logical restore drills** with recorded RTO.
4. **App-security alarms wired to a human** (S-12) — Terraform alarms exist; prove SNS delivery and subscription acknowledgement in AWS.
5. **AWS staging load test** at expected peak with bounded event lag, re-checking S-03/S-09/S-11 there.
6. **Staging re-verification** of the local fixes (S-01…S-09, S-11) against the production topology.

When all six are closed, repeat this checklist in staging, record evidence, and request a formal
go/no-go from the security and platform owners. Until then, the answer is **NO-GO**.
