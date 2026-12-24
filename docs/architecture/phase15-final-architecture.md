# Phase 15 — Final Architecture

**Date:** 2026-12-21
**Scope:** The complete ShieldX system as implemented through Phase 15, including the AWS
production target from Phase 14 and the AI security analyst from Phase 12.
**Status:** Architecture is internally consistent and implemented, but deployment is **NO-GO**
until the Phase 15 blocking findings are closed. This document describes what exists, not what is
proven in production.

**Companions:** [System overview](system-overview.md) (component detail),
[Technology decisions](technology-decisions.md), [AWS production](../deployment/aws-production.md),
[Security audit](../security/phase15-security-audit.md), [DR plan](../deployment/phase15-disaster-recovery-plan.md).

---

## 1. Design principles

1. **Fail closed on data, fail open on availability where explicit.** Tenant isolation and policy
   validation never degrade. The gateway prefers last-known-good policy over failing requests.
2. **One enforcement point for customer traffic.** The Go gateway is the only public data plane; the
   control API and event processor are private.
3. **Tenant isolation in depth.** Application-level membership checks plus PostgreSQL forced RLS with
   per-transaction organisation context.
4. **No cloud credentials in the browser.** The dashboard receives only `VITE_*` public config.
5. **The AI is advisory.** Deterministic local rules by default, external providers get redacted data
   and no tools; the gateway never blocks on AI output.
6. **Immutable, signed artifacts.** Images are scanned, SBOM'd, signed, and deployed by digest.

---

## 2. System context

```
                          ┌──────────────────────────────┐
   Security operator ────▶│  Dashboard (React SPA)       │
                          │  app.<domain>                │
                          └──────────────┬───────────────┘
                                         │ HTTPS, session cookie + CSRF
                          ┌──────────────▼───────────────┐
                          │  Control API (NestJS)        │
                          │  api.<domain>                │
                          └───┬──────────┬───────────┬───┘
                              │          │           │
                    ┌─────────▼──┐  ┌────▼─────┐  ┌──▼──────────┐
                    │ PostgreSQL │  │  Redis   │  │  Kinesis    │
                    │ (RDS, RLS) │  │ policy + │  │ events + DLQ│
                    └─────────┬──┘  │ counters │  └──┬──────────┘
                              │     └────┬─────┘     │
                              │          │           │ consume
                              │     ┌────▼───────────▼─────┐
                              │     │ Event processor      │
                              └────▶│ (TS, correlation)    │
                                    └──────────┬───────────┘
                                               │ optional
                                        ┌──────▼───────┐
                                        │ AI service   │
                                        │ (FastAPI)    │
                                        └──────────────┘

   End user ──▶ WAF ──▶ ALB ──▶ Gateway (Go) ──▶ Customer origin
                                 │  edge.<domain>
                                 ├── policy/counters: Redis
                                 ├── /api/*: Control API
                                 └── /ai/*: AI service (stripped)
```

### Component responsibilities

| Component | Tech | Public | Responsibility | Trust level |
| --- | --- | --- | --- | --- |
| Dashboard | React 19 / Vite 7 | via `app.*` | Operator UI; demo data in Phase 2, API-backed control plane | Untrusted browser |
| Control API | NestJS 11 / Prisma 6 | via `api.*` | Auth, RBAC, tenancy, control-plane CRUD, policy publication, ingest | Trusted app, tenant-scoped DB role |
| Gateway | Go 1.23 | via `edge.*` | WAF, abuse, routing, proxy, SSRF guard | Trusted enforcement point |
| Event processor | TS / ioredis / Kinesis | no | Consume, validate, dedup, persist, correlate incidents | Trusted internal worker |
| AI service | FastAPI | no | Advisory analysis; deterministic local provider default | Trusted internal, least privilege |
| PostgreSQL | 16 | no | Identity + control plane + events + incidents | Data tier |
| Redis | 7 | no | Policy snapshot cache, abuse counters, dedup, local event bus | Cache, not source of truth |
| Kinesis | managed | no | Production event stream + DLQ | Data tier |
| AWS Backup / S3 | managed | no | Backups, images, SBOMs | Data tier |

---

## 3. Trust boundaries

```
 B1 Internet
 ─────────────────────────────────────────────────────────────
 B2 AWS edge (WAF + ALB)          ← TLS termination, host routing
 ─────────────────────────────────────────────────────────────
 B3 Application VPC (private)     ← tasks, no public IPs
    ├─ B4 Control plane boundary  ← session, CSRF, RBAC, org context
    ├─ B5 Data plane boundary     ← policy cache, WAF/abuse decisions
    └─ B6 Worker boundary         ← queue messages are untrusted input
 ─────────────────────────────────────────────────────────────
 B7 Data tier                     ← RDS/Redis/Kinesis, SG-restricted
 ─────────────────────────────────────────────────────────────
 B8 AI provider boundary          ← redacted data only, no tools
```

| Boundary | Controls | Residual risk |
| --- | --- | --- |
| B1→B2 | AWS WAF managed rules + rate-based rules, TLS, ALB host rules | Volumetric DDoS beyond Shield Standard (no advanced) |
| B2→B3 | Security groups: only ALB SG reaches tasks; host allow-list per service | Misconfigured listener rule could forward arbitrary `Host` (S-01) |
| B3 internal | Task IAM roles per service; no shared credentials; VPC endpoints | Over-broad task role would widen blast radius |
| B4 | Argon2id, HTTP-only session, CSRF, MFA, lockout, RBAC, RLS | No global rate limit (S-03); docs exposed (S-02) |
| B5 | Versioned policy snapshot, SSRF netguard, request framing guards | Challenge fail-open (S-07); XFF trust (S-08) |
| B6 | Zod contract validation, dedup, DLQ, tenant existence check | Processor crash on Redis loss (S-04); slow recovery (S-09) |
| B7 | Private subnets, SG allow-list, encryption at rest/in transit, RLS | Restore/DR unproven |
| B8 | Redaction, no tools, no cloud credentials, internal bearer token | Provider-side retention unknown if external enabled |

---

## 4. Request flows

### 4.1 Operator control-plane flow

```
Browser
  │ 1. POST /api/auth/login            (email, password[, TOTP])
  ▼
Control API ── Argon2id verify ── LoginAudit (rate limit/lockout)
  │ 2. Set-Cookie: HttpOnly, SameSite; CSRF token bound to session
  ▼
Browser
  │ 3. GET /api/organizations/:id/...  (cookie + X-CSRF-Token + X-API-Version)
  ▼
Control API
  ├─ session lookup (hash), expiry, revocation check
  ├─ organisation == active org; membership revalidated
  ├─ permission check (RBAC)
  └─ Prisma transaction: set_config(app.current_organization, app.current_user)
        └─ RLS-enforced queries + audit_logs on privileged writes
  ▼
PostgreSQL
```

Policy changes additionally publish a new snapshot version to Redis (and the gateway refreshes on
its interval). Published snapshots are versioned (v1–v3); the gateway accepts older versions during
rolling deploys.

### 4.2 Edge data-plane flow

```
Client
  │ HTTPS
  ▼
WAF (regional) ── managed rules + per-IP rate rule
  ▼
ALB ── host rule edge.<domain> → gateway target group
  ▼
Gateway
  ├─ request ID validation/generation
  ├─ body-size limit, framing/smuggling guards (duplicate Host/CL, TE obfuscation)
  ├─ host normalisation → policy lookup
  ├─ trusted-proxy client identity       ← depends on GATEWAY_TRUSTED_INFRASTRUCTURE (S-08)
  ├─ abuse: allow/deny, reputation, temp block, rate limits, challenge
  │     └─ Redis counters/blocks (shared across instances)
  ├─ WAF: Coraza/CRS (MONITOR | SIMULATE | ENFORCE)
  ├─ SSRF guard on resolved origin addresses
  └─ proxy with timeouts, security headers, structured log
  ▼
Customer origin
```

Internal gateway endpoints (`/healthz`, `/readyz`, `/health/policy`, `/health/abuse`) are served by
the same listener. That is the S-01 exposure and must be split or authenticated before production.

### 4.3 Security event flow

```
Gateway / producers
  │ POST /api/internal/events/ingest  (Bearer ingest token)
  ▼
Control API
  ├─ contract validation (Zod), batch size, tenant existence, gateway consistency
  ├─ dedup key SET NX (900 s)
  ├─ rate limits (currently per batch — S-11)
  └─ publish
  ▼
Kinesis (prod)  /  Redis Streams (local)
  ▼
Event processor
  ├─ schema validation → sanitize metadata
  ├─ dedup release on failure
  ├─ persist SecurityEvent (Prisma, org context, unique eventId)
  ├─ correlate (5 min window, threshold 5, critical always) → incident upsert
  └─ optional notification
  ▼
PostgreSQL (security_events, security_incidents, incident_events)
```

Failure path: invalid payload or exhausted retries → DLQ (Kinesis DLQ stream or Redis dead-letter
list), with the attempt count preserved.

---

## 5. Data architecture

| Store | Data | Isolation | Retention | Backup |
| --- | --- | --- | --- | --- |
| RDS PostgreSQL | Identity, orgs, policies, incidents, events | Forced RLS per org; `shieldx_app` `NOBYPASSRLS` | Events: policy TBD (indexed by org/time); audit: TBD | PITR 30 d, AWS Backup 35 d, dump 365 d prod |
| ElastiCache Redis | Policy snapshot, counters, dedup, blocks, local stream | Single logical keyspace, tenant-prefixed keys | TTLs per key; stream trimmed | None (not source of truth) |
| Kinesis | Security events, DLQ | Stream-level IAM | 48 h (configurable) | None |
| S3 | Backups, images, SBOMs | Bucket policy + KMS | Per lifecycle | Versioned |
| Secrets Manager | DB URLs, tokens, signing key | Per-secret IAM | Rotated manually | None |

**Sensitive fields:** password hashes (Argon2id), MFA secrets (encrypted), session/CSRF tokens
(hashed), origin credentials (encrypted, never returned), API keys (hashed + prefix).

**Data residency:** single region today. DR replica is cross-region, which moves tenant data to the
DR region — confirm this is contractually acceptable.

---

## 6. AWS production topology

```
Region (primary)
├── VPC
│   ├── Public subnets
│   │   ├── ALB (TLS, app/api/edge host rules)
│   │   └── NAT gateways
│   ├── Private app subnets (no public IPs)
│   │   ├── ECS: dashboard  ×2
│   │   ├── ECS: control-api ×2
│   │   ├── ECS: gateway    ×3
│   │   ├── ECS: ai-service ×2
│   │   ├── ECS: event-processor ×1   (deliberate: no shard coordination)
│   │   └── ADOT sidecar (OTLP → X-Ray)
│   └── Private data subnets (no internet route)
│       ├── RDS PostgreSQL 16, Multi-AZ, encrypted
│       ├── ElastiCache Redis 7, 2 nodes, automatic failover, TLS+AUTH
│       └── Kinesis events (2 shards) + DLQ
├── Regional WAF (managed + rate-based) → ALB
├── KMS keys: data, secrets, logs
├── Secrets Manager
├── S3: backups, artifacts, SBOM
├── CloudWatch alarms → SNS
└── AWS Backup vault
```

**Per-service IAM (least privilege):**

| Service | Can |
| --- | --- |
| control-api | RDS, Redis, Kinesis write, read its secrets |
| event-processor | RDS, Kinesis read/write DLQ, Redis (if used), read its secrets |
| gateway | Redis, publish telemetry, read policy secret |
| ai-service | read its secret, outbound to approved provider only |
| dashboard | no AWS permissions |
| deploy role | ECR push, ECS register/update, pass only ShieldX task roles, OIDC-trusted |

---

## 7. Control mapping

| Threat | Control | Phase 15 result |
| --- | --- | --- |
| Credential stuffing | Argon2id, generic errors, per-email/IP lockout | PASS (local) |
| Session theft | HttpOnly/SameSite cookie, hashed tokens, rotation, revocation | PASS (local) |
| CSRF | Bound token, required on unsafe methods | PASS (local) |
| Privilege escalation | RBAC permission catalog, org-scoped roles | PASS (local) |
| Cross-tenant access | Membership revalidation + forced RLS | PASS (local) |
| SQL injection | Prisma parameterisation | PASS (local) |
| Stored XSS | React escaping, no dangerous sinks | PASS (local) |
| SSRF (origin) | Gateway netguard + DNS pinning | Gateway PASS; control API gap (S-06) |
| Request smuggling | Framing guards, duplicate header rejection | PASS (local) |
| Abuse / DDoS | WAF + rate limits + challenge | Partial (S-03, S-07, S-08) |
| Secret exposure | Secrets Manager, redaction, no committed secrets | PASS (static) |
| Supply chain | Trivy, SBOM, Cosign | Defined, unrun locally |
| Event integrity | Contract validation, dedup, DLQ | PASS; resilience FAIL (S-04/S-09) |
| Availability | Multi-AZ, replicas, cached policy | Design only; local degrade PASS |

---

## 8. Scaling model

| Component | Current setting | Scaling lever | Constraint |
| --- | --- | --- | --- |
| Gateway | 3 tasks | ECS service autoscaling on CPU/ALB RPS | WAF inspection is CPU-bound; needs production CPU benchmark |
| Control API | 2 tasks | ECS autoscaling on CPU/latency | Single Node process saturates ~650–700 RPS locally; scale out |
| Event processor | **1 task** | Kinesis shards (2) | No shard ownership; >1 task would duplicate/compete |
| AI service | 2 tasks | ECS autoscaling | Provider rate limits |
| Dashboard | 2 tasks | ECS autoscaling | Static nginx |
| RDS | Single Multi-AZ instance | Instance class, read replica for analytics | Writes are single-primary |
| Redis | 2 nodes, failover | Node type, sharding | Cache only; no persistence dependency |
| Kinesis | 2 shards provisioned (or on-demand) | Reshard | Consumer is the bottleneck, not the stream |

**Measured local ceilings (not production capacity):** API ~680 RPS health / ~420 RPS docs; gateway
~430 RPS with full inspection; origin ~1,800 RPS; Redis ~40–50k ops/s; PostgreSQL ~31k read TPS /
~1.7k write TPS. See [benchmarks](../benchmarks/phase15-performance-benchmarks.md).

---

## 9. Availability and DR

| Layer | Mechanism | Target |
| --- | --- | --- |
| AZ | Multi-AZ RDS, 2+ Redis nodes, tasks spread across AZs | Transparent |
| Task | ECS desired count + health checks + circuit breaker | < 1 min |
| Deployment | Rolling with circuit breaker and automatic rollback | < 15 min |
| Region | Cross-region RDS replica + AWS Backup copy; stateless tier re-applied | ≤ 4 h (replica) / ≤ 8 h (snapshot) |
| Data | PITR (RPO ≤ 15 min), logical dump (RPO ≤ 24 h) | Targets |
| Event loss | Kinesis 48 h retention only | Up to 48 h |

DR is operator-driven and manual by design (no split-brain automation). The full procedure and its
unproven status are in the [DR plan](../deployment/phase15-disaster-recovery-plan.md).

---

## 10. Known deviations from the intended architecture

These are deliberate or accepted-at-design-time differences that an operator must know about.

| # | Deviation | Impact | Reference |
| --- | --- | --- | --- |
| D-01 | Gateway serves internal handlers on the public listener, selected by `Host` | Critical exposure if ALB forwards a controlled Host | S-01 |
| D-02 | Swagger/OpenAPI mounted unconditionally | Route/schema disclosure | S-02 |
| D-03 | No global control-API rate limit | Trivial saturation | S-03 |
| D-04 | Event processor runs one task and has no shard coordination | Cannot scale consumers horizontally | §8 |
| D-05 | Event processor does not survive Redis loss | Manual restart, telemetry gap | S-04 |
| D-06 | Redis Streams recovery throughput is very low | Long backlog drain; freshness SLA unmet | S-09 |
| D-07 | Origin host validation exists only at the gateway | Unvalidated data persists for future consumers | S-06 |
| D-08 | Abuse challenge fails open without a secret | Silent control loss if config is missed | S-07 |
| D-09 | Client identity for abuse relies on `X-Forwarded-For` + trusted CIDRs | Spoofable if ingress is wrong | S-08 |
| D-10 | Ingest rate limits count batches, not events | Effective event ceiling much higher than documented | S-11 |
| D-11 | Application-security alerts defined but not proven in AWS | Detection may still depend on manual report until SNS delivery is verified | S-12 |
| D-12 | Gateway has no OTel tracing | Per-request decisions are log-only | `aws-production.md` |
| D-13 | No Shield Advanced / multi-region active-active | Large DDoS or region loss is a manual, slow recovery | `aws-production.md` |
| D-14 | AI defaults to deterministic local rules | External provider path is not exercised in production | Phase 12 |
| D-15 | Secrets rotation is manual | No automated rotation; DR requires secret recreation | DR plan |
| D-16 | Kinesis events are not archived | Loss beyond 48 h is unrecoverable | backup-restore |

---

## 11. Architectural verdict

The architecture is coherent: a single inspected data plane, a private control plane with layered
tenant isolation, an asynchronous event pipeline, and an advisory AI service, deployed as immutable
signed containers on ECS with managed data services.

It is **not production-ready** as of Phase 15. The gaps are concentrated in exposure management
(S-01, S-02), abuse resistance (S-03, S-07, S-08), and pipeline resilience (S-04, S-05, S-09), plus
unproven cloud controls (backup restore, failover, container scanning, alerting). None of these
requires an architectural redesign; they are bounded fixes and verification work.

**Next architectural milestone:** close the ten blockers in the
[deployment checklist](../deployment/phase15-production-deployment-checklist.md#10-gono-go-summary), then run a
staging load and DR drill to replace design targets with measured RTO/RPO and capacity numbers.
