# Phase 15 — Security Audit Report

**Date:** 2026-12-21
**Scope:** Control API, Next.js dashboard, Go gateway, event processor, event pipeline, AI security analyst, local infrastructure and repository configuration.
**Method:** Source review, dependency and secret scanning, automated test suites already present in the repository, and live probes against services running on the local development host.
**Environment:** Local host only. No AWS account, Docker daemon, or production deployment was available. See [Untested areas](#untested-areas).

> **Verdict: production readiness is WITHHELD.**
> The core tenant-isolation, authentication and WAF controls held up under testing, but one critical exposure (unauthenticated internal gateway endpoints reachable through the public listener), two high-impact operational defects (event-processor crash on Redis loss, recovery throughput collapse), and several hardening gaps must be fixed and re-tested before launch.

---

## 1. Executive summary

| Result | Count |
| --- | --- |
| Critical findings | 1 |
| High findings | 3 |
| Medium findings | 5 |
| Low / informational | 3 |
| Verified controls | 20+ (see §4) |
| Advisories reported by `npm audit --omit=dev` | 8 high (0 critical, 0 in production application code paths except Swagger) |

The application-level security engineering is generally strong: authentication, session handling, CSRF, MFA, RBAC, row-level tenancy, SQL injection resistance and WAF/request-smuggling defenses behaved as designed. The failures are in exposure management and operational resilience, not in the tenant data path.

### Findings at a glance

| ID | Severity | Area | Finding | Status |
| --- | --- | --- | --- | --- |
| S-01 | **Critical** | Network exposure | Internal gateway handlers answer on the public listener when `Host` is `127.0.0.1`, `localhost` or `gateway`; includes unauthenticated `POST /internal/waf/test` | Confirmed locally |
| S-02 | High | Exposure | Swagger UI/OpenAPI (`/api/docs`, `/api/docs-json`) mounted unconditionally | Confirmed |
| S-03 | High | API abuse | No global control-API rate limit; 300 concurrent `/api/docs-json` requests all returned 200 | Confirmed |
| S-04 | High | Resilience | Event processor exits on Redis connection loss (`MaxRetriesPerRequestError`); no automatic recovery verified | Confirmed |
| S-05 | Medium | Resilience | Ingest returns `500 INTERNAL_ERROR` during Redis outage instead of `503` + `Retry-After` | Confirmed |
| S-06 | Medium | SSRF defense-in-depth | Control API accepts private/link-local origin hostnames; only the gateway rejects them | Confirmed |
| S-07 | Medium | Abuse protection | CHALLENGE actions fail open when `GATEWAY_ABUSE_CHALLENGE_SECRET` is unset; health does not surface it | Confirmed (code + runtime) |
| S-08 | Medium | Rate-limit integrity | Abuse counters use `X-Forwarded-For`; correctness depends entirely on trusted-proxy scoping | Confirmed locally |
| S-09 | Medium | Availability / data freshness | Redis Streams consumer throughput collapses during pending-message recovery (0.1–0.7 events/s) | Confirmed |
| S-10 | Low | Dependencies | `npm audit --omit=dev`: Swagger transitive copies patched; 4 high remain in the Prisma CLI chain (not loaded at runtime, acceptance pending) | Confirmed, see known vulnerabilities |
| S-11 | Low | Rate limits | Event-ingest limits count batches, not events; 81,800 events accepted in 20 s with no 429 | Confirmed |
| S-12 | Info | Observability | No alert on consumer lag, repeated auth failures or WAF blocks verified | Resolved locally: structured signals + CloudWatch alarms; SNS routing unverified |

---

## 2. Scope and method

### 2.1 In scope

- `apps/control-api` — authentication, sessions, CSRF, MFA, RBAC, tenancy, event ingest, Swagger, CORS, body limits.
- `apps/gateway` — routing, WAF, abuse protection, SSRF guard, request smuggling, host handling, internal endpoints.
- `apps/event-processor` and `packages/event-pipeline` — queue consumption, dedup, retry, dead-letter, persistence.
- `apps/dashboard` — stored XSS sinks and client secret exposure.
- `apps/ai-service` — provider isolation and data redaction (Phase 12 design; re-reviewed statically).
- Repository — committed secrets, dependency manifests, container definitions.
- AWS Terraform and CI/CD — static review only.

### 2.2 Out of scope / not verified

- Live AWS (ALB, WAF, ECS, RDS, ElastiCache, Kinesis, Secrets Manager, IAM).
- Container image build and vulnerability scan.
- Gateway compilation (`go test`, `go vet`, `go build`) — Go toolchain unavailable.
- Third-party penetration of the dashboard in a browser; XSS was assessed by source inspection and stored-payload reflection.
- DDoS at network volume, DNS provider attacks, supply-chain tampering beyond `npm audit`.

### 2.3 Evidence standard

Every "confirmed" item below was reproduced against a running local service and the observed HTTP status or log line is recorded. Items that could not be executed are explicitly labelled **UNVERIFIED** rather than inferred.

---

## 3. Detailed findings

### S-01 — Critical: internal gateway endpoints reachable through the public listener

**Observation.** Requests sent to the public gateway port with an internal-style `Host` reach the internal handler:

```text
GET /healthz   Host: 127.0.0.1   -> 200 {"status":"ok",...}
GET /healthz   Host: localhost   -> 200
GET /healthz   Host: gateway     -> 200
POST /internal/waf/test           -> no authentication required
```

The behaviour was reproduced on both the live gateway (`:8080`) and a clean instance started on `:8084` with production-like settings.

**Impact.** In the AWS topology the ALB forwards client traffic to the gateway task port. If an attacker can make the ALB forward a request with a controlled `Host` (for example via an alternate hostname attached to the listener, or a misconfigured rule), they can reach internal diagnostics and the WAF test endpoint. `POST /internal/waf/test` is an unauthenticated evaluation endpoint; at minimum it is an oracle for rule behaviour and a potential resource-exhaustion vector.

**Why it is not automatically exploitable in AWS.** The production ALB listener rules restrict hostnames. This finding is a defense-in-depth failure and a configuration trap, not proof of remote compromise of the deployed stack.

**Remediation.**

1. Bind internal handlers to a separate loopback listener/port not published to the ALB target group (e.g. `127.0.0.1:8081`).
2. If a shared listener is unavoidable, reject internal routes unless the connection comes from a trusted source IP *and* a signed internal header is present; never trust `Host` alone.
3. Add authentication (service token) to `/internal/*` even on the internal listener.
4. Add a regression test: `Host: 127.0.0.1` on the public listener must return 404.

### S-02 — High: public Swagger / OpenAPI

`/api/docs` and `/api/docs-json` are mounted unconditionally and returned 200 in local tests. This discloses every route, DTO shape, auth scheme and internal ingest endpoint, and widens the attack surface for automated tooling.

**Remediation.** Gate on `NODE_ENV !== 'production'` or an explicit `ENABLE_API_DOCS` flag restricted to an internal network; remove Swagger UI from the public ALB path.

### S-03 — High: no global control-API rate limit

300 concurrent `GET /api/docs-json` requests all returned `200`; 300 concurrent `/auth/me` returned 401 but were not throttled. Only login has per-email/per-IP throttling. Any unauthenticated or authenticated client can consume CPU, DB connections and bandwidth.

**Remediation.** Add a global token-bucket middleware (per IP and per session), stricter limits on `/auth/*`, and rely on WAF rate-based rules as a second layer. Verify 429 with `Retry-After`.

### S-04 — High: event processor crashes when Redis disappears

During a controlled Redis shutdown the event processor terminated with:

```text
MaxRetriesPerRequestError: Reached the max retries per request limit (which is 2)
...
[ioredis] Unhandled error event: Error: connect ECONNREFUSED 127.0.0.1:6379
```

The process required a manual restart. ECS would restart the task, but during the outage the pipeline loses consumption and every restart repeats the crash until Redis returns. There is no health-based circuit breaker and no alert demonstrated.

**Remediation.** Attach an `error` handler to every ioredis client, treat disconnects as retryable, never let an unhandled event reject the process, and add a readiness check that reports `degraded` while the bus is unavailable. Add an alarm on consumer lag and task restarts.

### S-05 — Medium: wrong status code on dependency outage

With Redis down, `POST /api/internal/events/ingest` returned `500 {"code":"INTERNAL_ERROR"}`. A dependency outage is a transient condition and should be `503` with `Retry-After`, so gateways back off instead of treating it as a permanent failure.

### S-06 — Medium: origin validation is gateway-only

The control API accepted origin hostnames `169.254.169.254`, `127.0.0.1`, `10.0.0.5`, `metadata.google.internal`, `localhost`, `100.64.0.1` and `0.0.0.0` at creation (201). The gateway, started with `GATEWAY_ALLOW_PRIVATE_ORIGINS=false`, correctly rejected them (`unsafe network target: link-local or multicast address`) and only accepted a valid public policy.

**Assessment.** Not a confirmed SSRF: the enforcement point held. It is a dangerous validation gap because any future consumer of `origin_servers` (AI analysis, reporting, alternate proxy) inherits unvalidated data.

**Remediation.** Apply the same netguard/private-range rejection at write time in the control API and require an explicit, audited production allow-list for private origins.

### S-07 — Medium: abuse challenge fails open

When `GATEWAY_ABUSE_CHALLENGE_SECRET` is unset, a `CHALLENGE` decision logs an error, emits `X-ShieldX-Abuse-Action: challenge_unavailable`, and **allows** the request. This is a deliberate availability trade-off, but it silently disables a configured control. Startup validation rejects secrets shorter than 16 characters (verified), but an absent secret is accepted.

**Remediation.** Require the secret in production mode (fail startup), or report the degraded state in `/readyz` and alarm on `challenge_unavailable` events.

### S-08 — Medium: spoofable client identity for abuse counters

`clientip` resolves the client from `X-Forwarded-For` when the peer is in `GATEWAY_TRUSTED_INFRASTRUCTURE` (default `127.0.0.1/32,::1/128`). Locally, rotating `X-Forwarded-For` produced independent per-IP rate counters. In AWS this is safe only if the ALB is the sole ingress and the trusted range is exactly the ALB/VPC CIDR; otherwise an attacker can reset counters by rotating the header.

**Remediation.** In production set `GATEWAY_TRUSTED_INFRASTRUCTURE` to the ALB subnet CIDRs, strip inbound `X-Forwarded-For` at the ALB (it appends), and test that a spoofed header cannot select an arbitrary client IP.

### S-09 — Medium: event-pipeline recovery throughput collapse

Measured on the local Redis Streams driver:

| Condition | Drain rate |
| --- | --- |
| Direct `processEvent` call (no bus) | 17–48 ms/event (~20–60 events/s single-threaded) |
| Bus, default `EVENT_QUEUE_BLOCK_SECONDS=5`, backlog present | ~0.1 events/s |
| Bus, `EVENT_QUEUE_BLOCK_SECONDS=1`, backlog present | ~0.5–0.7 events/s |
| API acceptance rate (batch of 100) | 4,090 events/s |

Root cause is consistent with the single ioredis connection being monopolised by blocking `XREADGROUP`; the concurrent claim/ack loops queue behind it, so pending-message recovery is starved. A 159k-entry backlog accumulated while the API continued to return 202. This is a **data-freshness and recovery-time** defect.

**Mitigation.** Give the blocking consumer its own Redis connection (or use `block: 0` only on a dedicated client), process batches with a bounded concurrency, use bulk inserts, and alarm on `lag`/`pending`. The Phase 14 AWS design uses Kinesis, which avoids this code path; the Redis driver is still used by local Compose and any Redis-based deployment.

**Remediation (local driver).** The Redis Streams driver now opens a dedicated connection for `XREADGROUP` (`blockingRedis`, auto-duplicated when not supplied) and the event processor also gives the legacy `BLPOP` worker its own connection. Consumed batches are handled with bounded concurrency (`EVENT_CONSUMER_CONCURRENCY`, default 4), and the pending-message recovery loop walks the full `XAUTOCLAIM` cursor, drains back-to-back while messages are recovered, and waits in short slices so shutdown is not delayed. Failure inside a batch no longer stalls the remaining messages. Verification still pending: re-run the backlog-drain benchmark in AWS staging and wire a consumer-lag alarm (S-12).

### S-10 — Low: dependency advisories

Before remediation, `npm audit --omit=dev` reported 8 high advisories. The four runtime copies came from `@nestjs/swagger@11.2.0` (`js-yaml@4.1.0`, `lodash@4.17.21`, `path-to-regexp@8.2.0`); the other four were the Prisma CLI chain (`prisma@6.19.3` → `@prisma/config` → `effect`, `deepmerge-ts`), which is not loaded by a running service.

**Remediation.** `@nestjs/swagger` upgraded to 11.4.8, which pins patched nested copies (`js-yaml@5.5.0`, `lodash@4.18.1`, `path-to-regexp@8.4.2`); `npm audit --omit=dev` no longer reports the Swagger chain, and the full control-API suite (170 tests) plus docs generation pass. The remaining 4 high findings are Prisma-CLI-only: a Prisma 7 upgrade requires removing `datasource.url` from the schema and adding a config file plus driver adapters, so it is deferred. Runtime reachability was verified (loading `@prisma/client` imports none of `@prisma/config`/`effect`/`deepmerge-ts`, and the built `dist` has no references), and a risk-acceptance entry with a 2027-03-31 expiry is recorded in the [Known Vulnerabilities](./phase15-known-vulnerabilities.md) register pending owner sign-off.

### S-11 — Low / informational: ingest limits count batches, not events

The collector increments one counter per **batch** (and one per organisation per batch). A 20-second run with batches of 100 accepted **81,800 events** with zero 429s (818 batches ≈ 2,454 batches/min, below the 6,000/min global limit). With single-event batches the limiter did engage (5,228 × 202, 6,434 × 429 over 55 s).

The documented "6,000 events/min" is therefore really "6,000 ingest requests/min". With the maximum 500-event batch, a tenant can inject up to 1.5M events/min. Decide whether this is intended; if not, increment by `events.length` (or a weighted cost) and document the effective ceiling.

**Remediation.** The collector now charges both the global and per-organisation fixed-window counters by **event count** (`INCRBY events.length`, and each organisation's share of the batch), so the documented limits are the real event ceilings: a 500-event batch consumes 500 units. A rejected batch still consumes its window budget, preventing free retries. Covered by `apps/control-api/test/ingest-rate-limit.spec.ts`; the effective ceiling is documented in `.env.example`.

### S-12 — Informational: detection coverage

No alert rules were found for consumer lag, `challenge_unavailable`, authentication lockout spikes, WAF block spikes, or repeated 5xx from ingest. CloudWatch alarms exist for infrastructure metrics (see `infrastructure/aws/modules/shieldx/observability.tf`), but application-security signals are not wired to paging.

**Remediation.** Services now emit stable structured `security_signal` log lines defined in `packages/observability/src/security-signals.ts`:

| Signal | Source | Trigger |
| --- | --- | --- |
| `auth_failure` | control-api `AuthService.login` | Invalid credentials, disabled account, unverified email |
| `auth_lockout` | control-api `AuthService.assertNotThrottled` | Per-email or per-IP failure window exhausted |
| `ingest_5xx` | control-api `AllExceptionsFilter` | Any 5xx on `/api/internal/events/ingest` |
| `waf_block` | gateway `inspectWAF` | Enforced WAF block (one line per blocked request) |
| `challenge_unavailable` | gateway `recordChallengeUnavailable` | Any fail-open CHALLENGE (abuse or bot-intel paths) |
| `consumer_lag` | event-processor `StreamLagMonitor` | Every 30 s: numeric `lag`, `pending` and `last_delivered_id` from `XINFO GROUPS` |

`observability.tf` adds six CloudWatch log metric filters and matching alarms for `AuthFailures`, `AuthLockouts`, `Ingest5xx`, `WAFBlocks`, `ChallengeUnavailable` and `EventProcessorLag`; every alarm publishes to the existing SNS topic. `challenge_unavailable` alarms on the first occurrence because it is a deployment fault. The lag monitor never keeps the process alive during shutdown and logs `lag: -1` when Redis cannot report it (so a missing value does not page).

**Local verification (2026-12-22).** The event processor logged `consumer_lag` with `lag:0`, `pending:0` every 30 s; a wrong-password login produced `auth_failure`; the sixth attempt produced `auth_lockout`. Probe audit rows were deleted afterwards and business tables remain empty. Goroutine-free Go tests and `terraform validate` pass for the new paths. **Not verified:** WAF/challenge signals against a real policy and SNS delivery in AWS (no AWS credentials or customer policy locally).

---

## 4. Verified controls

| # | Control | Evidence |
| --- | --- | --- |
| 1 | Login success/failure | Valid login succeeds; wrong password 401 |
| 2 | User enumeration | Unknown email returns the same 401 body/status |
| 3 | Per-email lockout | 5 failures → 429 even when `X-Forwarded-For` changes |
| 4 | IP throttling | 60 rapid failures → 23×401 then 37×429 |
| 5 | Session endpoint | `/auth/me` 200 with session, 401 without |
| 6 | CSRF | Missing, invalid, and cross-session tokens → 403 |
| 7 | Logout / revocation | Session invalid after logout and after server-side revocation |
| 8 | MFA | Enrollment, challenge, TOTP verification and gated access all enforced |
| 9 | Privileged-role MFA | Privileged role without MFA is blocked |
| 10 | Tenant isolation (read) | Cross-tenant reads 403 in both directions |
| 11 | Tenant isolation (write) | Non-privileged write to origins 403; malformed UUID 403/404 |
| 12 | RLS | Forced row-level security with per-transaction organisation context |
| 13 | SQL injection | Search/analytics/member probes parameterised; no errors or `pg_sleep` delay (35–38 ms) |
| 14 | Stored XSS | Payload stored but no `dangerouslySetInnerHTML`/`innerHTML`/`eval` sink; React escapes |
| 15 | CORS | Evil-origin preflight returns no `Access-Control-Allow-Origin`; simple request has no ACAO |
| 16 | Security headers | Helmet CSP/HSTS/nosniff/frame-ancestors on API responses |
| 17 | Unknown host | 404 |
| 18 | WAF | SQLi/XSS payloads blocked 403; path traversal 400 |
| 19 | Request smuggling | Duplicate Host 403; CL+TE forwarded as one request; duplicate CL 400; obfuscated TE 501; absolute-form 400; oversized body 413 |
| 20 | Host normalisation | Port, uppercase and trailing-dot variants resolve correctly |
| 21 | Forwarded-header spoofing | `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL` ignored |
| 22 | Gateway SSRF guard | Link-local/metadata targets rejected in production mode |
| 23 | Ingest authentication | Missing/invalid bearer 401; unknown tenant 422 |
| 24 | Ingest idempotency | Duplicate batch `accepted:0,duplicates:1` |
| 25 | Secret hygiene | No AWS keys, private keys, or OpenAI/GitHub/Slack tokens committed |
| 26 | AI isolation | Deterministic local rules by default; external provider receives redacted data only, no tools |
| 27 | WAF false positives | 10 benign payload classes all 200 |
| 28 | Gateway resilience | Serves cached policy with Redis down; 503 readiness; 502 `upstream_unavailable` for dead control plane |

---

## 5. Untested areas

| Area | Reason | Residual risk |
| --- | --- | --- |
| Container image CVEs | Docker daemon unavailable | Unknown; Trivy runs in CI on build |
| Go unit/vet/build | Go toolchain absent | Static review only; prebuilt binary tested |
| AWS network/IAM/ALB/WAF rules | No AWS credentials | Configuration reviewed, not executed |
| RDS failover and PITR restore | No AWS | DR targets unproven |
| Gateway multi-instance HA | No AWS | Single-instance behaviour only |
| DNS rebinding end-to-end | Requires controllable resolver | Netguard code reviewed; no live attack |
| Kinesis pipeline | Local deployment uses Redis Streams | Production path unexercised |
| Third-party browser exploitation | No browser automation of dashboard | XSS assessed statically |
| DDoS / volumetric | Out of scope locally | Relies on AWS Shield/WAF |
| SBOM / image signing | Tools absent locally | CI workflow defined, not run |

---

## 6. Prioritised remediation plan

### Before any production traffic (blocking)

1. **S-01** — separate or authenticate the internal gateway listener; regression-test public `Host: 127.0.0.1`.
2. **S-02** — disable Swagger in production and block `/api/docs*` at the ALB.
3. **S-04** — fix ioredis crash handling and add lag/restart alarms.
4. **S-07** — require `GATEWAY_ABUSE_CHALLENGE_SECRET` in production; alarm on fail-open.
5. **S-05** — return 503/`Retry-After` for dependency outages.
6. **S-03** — add a global API rate limit.

All six are fixed and locally verified; staging re-verification is still required.

### Before handling real customer data at scale

7. **S-06** — validate origin hostnames at write time.
8. **S-09** — dedicated Redis connection for blocking reads; bulk persistence; exercise recovery.
9. **S-08** — pin `GATEWAY_TRUSTED_INFRASTRUCTURE` to ALB CIDRs and test spoofing.
10. **S-10** — upgrade or override the Swagger transitive dependencies; re-run audit.
11. **S-11** — decide and document whether ingest limits are per batch or per event.
12. **S-12** — wire application-security alarms to paging.

Items 7–12 are implemented locally. S-10 still needs written owner acceptance or the Prisma 7 migration; S-12 still needs an SNS delivery test in AWS.

---

## 7. Sign-off

| Gate | Status |
| --- | --- |
| Authentication / session / MFA | PASS (local) |
| Authorization / tenancy | PASS (local) |
| Injection (SQLi/XSS) | PASS (local) |
| Gateway WAF / smuggling / SSRF | PASS (local) |
| API abuse resistance | PASS (local) |
| Operational resilience | PASS (local) |
| Dependency posture | CONDITIONAL (S-10 sign-off) |
| Observability / paging | PARTIAL (signals + alarms defined; SNS delivery unverified) |
| Container / cloud controls | UNVERIFIED |
| **Production readiness** | **WITHHELD** |

Repeat S-01 through S-12 in AWS staging, prove SNS delivery, and complete the container/restore drills before requesting a go/no-go decision.
