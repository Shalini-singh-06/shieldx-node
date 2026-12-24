# ShieldX System Overview

## Purpose

ShieldX is a security platform foundation for websites and APIs. Phase 1 establishes the
service topology, contracts, storage, observability and local deployment model. Enforcement and
analysis capabilities are deliberately deferred.

## Services

| Service         | Runtime                                           | Responsibility                                                                                                  | Phase 1 status                                                        |
| --------------- | ------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| Dashboard       | React 19, Vite 7, Tailwind 3, shadcn/ui, Recharts | Phase 2 operator UI backed by demo data                                                                         | Implemented UI, demo data only                                        |
| Control API     | NestJS 11, Prisma 6                               | Authentication, RBAC, organization management, control-plane resources, website onboarding, WAF/abuse policy publication, health, data access | Implemented Phase 3 auth + Phase 4 control plane + Phase 5 onboarding + Phase 7/8 policy publication |
| Gateway         | Go 1.23                                           | Routing, security headers, body limit, WAF and abuse enforcement, health                                        | Implemented Phase 7 WAF + Phase 8 abuse protection                    |
| AI service      | FastAPI, Pydantic                                 | Analysis service interface                                                                                      | Health/interface only                                                 |
| Event processor | TypeScript, ioredis                               | Consume security events, persist to PostgreSQL                                                                  | Runnable worker scaffold                                              |
| PostgreSQL      | PostgreSQL 16                                     | Global identity tables plus organization-scoped control-plane tables                                            | Schema + migrations + RLS                                             |
| Redis           | Redis 7                                           | Event queue and cache foundation                                                                                | Queue/cache                                                           |

## Request flow

### Operator traffic

```
Browser → Dashboard → demo-data service (in-browser)          # Phase 2 demo surface
Browser → Control API /api/auth, /api/organizations           # Phase 3 real API
Browser → Control API /api/organizations/:orgId/...           # Phase 4 control plane
Browser → Control API .../websites/:id/onboarding/...         # Phase 5 onboarding workflow
```

The Phase 2 dashboard reads from a deterministic in-browser demo-data service. It does not fetch
security metrics, billing data or identity records from a backend. The dashboard reads only public
`VITE_*` configuration and never receives database, Redis or model-provider credentials.

Dashboard workspace authentication is a demo session stored in `localStorage`
(`shieldx.demo.session`). It gates routes for navigation realism only and is not a security
boundary. Demo scenarios (`normal`, `empty`, `error`) exercise loading, empty and error states.

Phase 3 adds a separate server-side authentication model on the control API. The API issues
HTTP-only session cookies, enforces CSRF on unsafe methods, rotates sessions on privilege changes
and stores only hashed token material. Organization routes validate the requested organization
against the session's active organization and revalidate membership from the database.

Phase 4 extends that model with organization-scoped control-plane resources. Each request runs in
a Prisma transaction that sets `app.current_organization` and `app.current_user`, so RLS and
explicit `organizationId` filters both constrain the query. Privileged writes append an
`audit_logs` row in the same transaction. Routes are versioned with the `X-API-Version` header
(current version `1`) and documented at `/api/docs`.

Phase 5 adds a per-website onboarding state machine. It issues DNS verification tokens, probes
domain ownership and origin reachability through an injectable network probe, records simulated
TLS certificate metadata, verifies the DNS cutover to the configured edge target, and only then
activates protection. Outbound probes enforce SSRF protections: hostname and IP range checks,
port allowlisting, DNS revalidation and pinned-address connections. Origin credentials are
encrypted at rest and never returned. A protected website is not downgraded by a successful
origin re-check or certificate re-provision; a failed origin re-check deactivates protection.
Certificate issuance is local and simulated — no public certificate authority is contacted.

Phase 7 turns the gateway into an enforcing data plane. The control API publishes snapshot version
2 with per-host WAF settings and ordered rules; the gateway runs Coraza with the embedded OWASP CRS
and supports `MONITOR` (log only), `SIMULATE` (log a would-be block) and `ENFORCE` (block). The
gateway still accepts v1 snapshots, so a rolling deploy cannot silently disable inspection.

Phase 8 adds snapshot version 3 with a per-host `abuse` block. The gateway evaluates trusted
infrastructure, allow lists, reputation, temporary blocks, deny lists and multi-scope rate limits
before the WAF, and stores shared counters, blocks and reputation scores in Redis. Challenges are
stateless HMAC-signed proofs of work. ASN/geographic metadata is operator-supplied and simulated;
no GeoIP database or external threat feed is used.

### Edge traffic

```
Client → Gateway :8080
            ├── /.well-known/shieldx-challenge  → gateway (proof of work)
            ├── /api/*  → Control API :3000
            ├── /ai/*   → AI service :8000 (prefix stripped)
            └── /healthz, /readyz, /health/policy, /health/abuse
```

The gateway loads a versioned policy snapshot (v1–v3) from Redis on a refresh interval and keeps
a last-known-good copy, so request handling never queries PostgreSQL. It applies:

- client-address resolution through trusted proxy chains;
- Phase 8 abuse inspection (trusted-infrastructure exemption, allow/deny lists, reputation,
  temporary blocks, rate limits, challenge verification);
- Phase 7 Coraza/CRS WAF inspection with `MONITOR`, `SIMULATE` and `ENFORCE` modes;
- request ID validation/generation and propagation;
- security response headers (nosniff, DENY framing, no-referrer, restrictive CSP);
- request body size limiting;
- upstream timeouts and structured request logs;
- graceful shutdown and panic recovery.

Abuse decisions run before the WAF and before the origin proxy. A request blocked by abuse never
reaches Coraza. Rate counters, temporary blocks and reputation live in Redis so multiple gateway
instances share enforcement; a short timeout and circuit breaker degrade to per-instance counters
rather than failing the data plane. See
[traffic-abuse protection](../security/traffic-abuse-protection.md).

### Event flow

```
Producer → LPUSH shieldx:security-events
Event processor → BLPOP → validate contract → Prisma insert
                            └── failure → dead-letter list
```

Events are validated with the shared Zod contract before persistence. Invalid payloads and
database failures are moved to `shieldx:security-events:dead-letter`.

## Data model

Global identity tables:

| Model          | Key fields                                                   | Notes                                                                                        |
| -------------- | ------------------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| `User`         | unique `email`, `passwordHash`, `emailVerifiedAt`, MFA flags | Argon2id digest; MFA secret encrypted                                                        |
| `Organization` | unique `slug`, name                                          | Tenant boundary                                                                              |
| `Membership`   | `(organizationId,userId)`, `role`, `status`                  | Role matrix: OWNER/ADMIN/SECURITY_ANALYST/SECURITY_OPERATOR/READ_ONLY_VIEWER/BILLING_MANAGER |
| `Invitation`   | organization, email, role, token hash, expiry                | Capability-scoped accept flow                                                                |
| `Session`      | user, token hash, CSRF hash, active organization, expiry     | Rotated on privilege changes                                                                 |
| `MfaChallenge` | user, token hash, expiry                                     | Short-lived pre-session challenge                                                            |
| `RecoveryCode` | user, code hash, used-at                                     | Single use                                                                                   |
| `AuthToken`    | user, type, token hash, expiry                               | Email verification and password reset                                                        |
| `LoginAudit`   | email, IP, outcome, timestamp                                | Drives database-backed throttling                                                            |

Control-plane tables (organization-scoped and RLS-enforced unless noted):

| Model                           | Table                              | Key fields                                                                          | Notes                                                                        |
| ------------------------------- | ---------------------------------- | ----------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `Website`                       | `websites`                         | organization, unique domain, status, protection mode, onboarding state              | Parent for domains, origins, rules and incidents; tracks proxy/health state  |
| `DomainVerification`            | `domain_verifications`             | organization, website, domain, status, method, token, CNAME target, primary flag    | DNS ownership records with attempt and result metadata                       |
| `OriginServer`                  | `origin_servers`                   | organization, website, label, hostname, port, protocol, health, verification status | SSRF-safe probes only; auth credentials encrypted at rest and never returned |
| `SslCertificate`                | `ssl_certificates`                 | organization, website, issuer, fingerprint, expiry, renewal, simulated flag         | Simulated local lifecycle; no public certificate authority                   |
| `Policy`                        | `security_policies`                | organization, website, mode, enabled, abuse settings                                | `MONITOR`/`ENFORCE` modes and Phase 8 abuse settings are published to the gateway |
| `PolicyVersion`                 | `policy_versions`                  | policy, version, JSON document                                                      | Historical policy documents                                                  |
| `WafRule`                       | `waf_rules`                        | organization, website, pattern, action, priority                                    | Published in snapshot v2 and enforced by the gateway WAF                     |
| `PolicyRule`                    | `policy_rules`                     | policy, expression, action, priority                                                | Nested policy rule set                                                       |
| `IpList`                        | `ip_lists`                         | organization, website, value, action, scope, expiry                                 | Published in snapshot v3; protected ranges rejected on write                 |
| `RateLimitRule`                 | `rate_limit_rules`                 | organization, website, path, scope, threshold, action                               | Published in snapshot v3; shared Redis counters at the edge                  |
| `TemporaryBlock`                | `temporary_blocks`                 | organization, website, value, action, expiry                                        | Published in snapshot v3 and mirrored to Redis TTL keys                      |
| `IpMetadata`                    | `ip_metadata`                      | organization, cidr, asn, organization name, country, simulated flag                 | Operator-supplied; always labelled simulated, no GeoIP provider              |
| `Incident`                      | `security_incidents`               | organization, website, severity, status, assignee                                   | Timeline through `IncidentEvent`                                             |
| `IncidentEvent`                 | `incident_events`                  | incident, actor, type, message                                                      | Append-only incident timeline                                                |
| `Notification`                  | `notifications`                    | organization, optional user, type, read-at                                          | Org-wide or per-user                                                         |
| `Subscription`                  | `subscriptions`                    | organization, plan, seats, status                                                   | Local records; no payment processor                                          |
| `UsageRecord`                   | `usage_records`                    | organization, metric, quantity, period                                              | Stored usage only                                                            |
| `Invoice`                       | `invoices`                         | organization, number, amount, status                                                | Local records; no payment processor                                          |
| `Role`                          | `roles`                            | organization (nullable for system), key, permissions                                | Six seeded system roles plus custom roles                                    |
| `Permission` / `RolePermission` | `permissions` / `role_permissions` | key, role linkage                                                                   | 40-permission catalog                                                        |
| `SecurityEvent`                 | `security_events`                  | organization, time, source IP, method, path, rule, action, severity                 | Indexed for organization/time and severity queries                           |
| `AuditLog`                      | `audit_logs`                       | organization, actor, action, resource, metadata                                     | Append-only intent; retention TBD                                            |
| `ApiKey`                        | `api_keys`                         | organization, prefix, key hash, scopes                                              | Phase 4 schema support                                                       |
| `Integration`                   | `integrations`                     | organization, provider, status, config                                              | Configuration only; no outbound calls                                        |

All child records cascade on organization deletion. UUID primary keys are generated by the
database. Every organization-scoped table has `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL
SECURITY`. Policies compare `organizationId` to transaction-local
`app.current_organization`; memberships additionally allow a user's own rows via
`app.current_user`, and invitations allow a token-hash capability lookup via
`app.current_invitation_token`. The API must connect as a non-superuser, non-`BYPASSRLS` role.

## Authentication and authorization

- **Registration:** hashed password, email-verification token, no session until verified.
- **Login:** Argon2id verification, generic failure responses, per-email/IP failure throttling
  backed by `LoginAudit`.
- **Sessions:** random token stored hashed, HTTP-only same-site cookie, CSRF token bound to the
  session and required on unsafe methods, idle and absolute expiry, rotation on MFA/role changes.
- **MFA:** TOTP with a ±1 step window. Privileged roles without MFA receive a partial session and
  are blocked with `MFA_REQUIRED` until setup completes. Enabled users pass a challenge before a
  full session is issued.
- **RBAC:** a 40-permission catalog with six seeded system roles and organization-local custom
  roles. Controllers declare required permissions and organization controllers read the role from
  validated database context, never from request input. Viewers are read-only and have no billing
  access.
- **Tenant isolation:** requested organization must equal the session's active organization;
  membership is revalidated on every request. Cross-tenant resource IDs return `404`. Tenant
  queries execute in a transaction that sets `app.current_organization` / `app.current_user`.
- **Audit and versioning:** privileged control-plane writes append `audit_logs` in the same
  transaction. Routes are versioned with `X-API-Version` (default `1`) and documented with
  OpenAPI at `/api/docs`.

## Health model

Every service exposes liveness and readiness:

- **Liveness** answers "is the process running?" and never checks dependencies.
- **Readiness** checks required dependencies and returns HTTP 503 when any is down.

Shared response shape (`packages/shared-types`):

```json
{
  "status": "ok|degraded|down",
  "service": "control-api",
  "version": "0.1.0",
  "environment": "development",
  "timestamp": "2026-01-01T00:00:00.000Z",
  "uptimeSeconds": 42,
  "checks": {
    "database": { "status": "ok", "latencyMs": 2 },
    "redis": { "status": "ok", "latencyMs": 1 }
  }
}
```

The gateway reports upstream readiness as `control_api` and `ai_service` checks.

## Observability

- Node services emit Pino JSON logs with `service`, `environment`, `version`, `level` and
  `message`.
- The gateway emits `slog` JSON with equivalent fields.
- The AI service emits JSON lines with request metadata.
- Request IDs are validated against `^[a-zA-Z0-9._:-]{8,128}$` and propagated via `X-Request-ID`.
- Redaction covers passwords, tokens, API keys, authorization and cookie headers.

## Configuration

Configuration is validated at startup:

- Node: Zod schemas in `packages/shared-types/src/env.ts`.
- Python: Pydantic Settings in `apps/ai-service/app/config.py`.
- Go: `apps/gateway/internal/config`.

Invalid configuration fails the process before it serves traffic. `.env.example` documents every
variable; `.env` is local-only and ignored.

## Phase boundaries

Implemented now: the Phase 2 dashboard (22 screens, demo data, demo auth, responsive layout),
Phase 3 server-side authentication, MFA, organization/member/RBAC management, audit history,
Phase 4 organization-scoped control-plane CRUD (websites, domains, origins, policies, WAF rules,
IP lists, rate limits, incidents, events, analytics, notifications, integrations, billing,
roles, users and audit logs), Phase 5 website onboarding, DNS domain verification, SSRF-safe
origin validation, simulated TLS lifecycle, DNS cutover and traffic verification, Phase 7
Coraza/CRS WAF enforcement driven by published snapshot v2, Phase 8 IP lists, multi-scope rate
limits, temporary blocks, proof-of-work challenges, reputation, simulated ASN/geo metadata and
shared Redis enforcement driven by snapshot v3, header API versioning, OpenAPI, PostgreSQL RLS
tenant isolation, topology, contracts, validated config, health, logging, schema, queue worker,
local Compose deployment.

Not implemented: wiring the real Phase 3/4/5 session into the dashboard UI, outbound email delivery,
AI providers, outbound integration calls, payment processing, production TLS or a public
certificate authority, a real ShieldX edge to receive cutover traffic, secret management,
metrics/tracing backends, multi-region operation and production-grade abuse capacity or
availability. Phase 2 dashboard data is demo-only and is labelled as such in the interface;
Phase 4 analytics and billing figures are derived from stored local rows and are never presented
as live traffic. Phase 5 certificate issuance is explicitly simulated, and onboarding probes
cannot be pointed at internal networks. Phase 7/8 enforcement is verified against local origins
and a single local Redis instance; abuse enforcement degrades to per-instance counters during a
Redis outage and ASN/geo data is operator-supplied and simulated.
