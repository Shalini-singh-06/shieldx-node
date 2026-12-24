# ShieldX Security Model

## Scope

This document describes the security posture of the current foundation, through Phase 8, with the
Phase 15 verification results appended at the end. It separates implemented controls from
capabilities that remain deliberately absent. Phase 7 WAF and Phase 8 abuse enforcement are real
code paths, but they are verified only in a local, simulated deployment. Nothing here claims
production readiness, capacity or high availability.

## Implemented controls

| Area | Control |
| --- | --- |
| Configuration | Fail-fast validation of environment variables in every service |
| Secrets | `.env` ignored; only `.env.example` tracked; server values never sent to the browser |
| Frontend | Only `VITE_*` values are embedded in the bundle |
| Logging | Structured JSON with redaction of passwords, tokens, API keys, authorization and cookies |
| Correlation | Validated `X-Request-ID`; rejected IDs are replaced |
| Gateway | Security headers, body-size limit, upstream timeouts, panic recovery, trusted-proxy client identity |
| WAF | Coraza/CRS in `MONITOR`, `SIMULATE` or `ENFORCE` mode, driven by a Redis policy snapshot and last-known-good cache |
| Abuse protection | Allow/deny lists, CIDR checks, multi-scope rate limits, temporary blocks, proof-of-work challenges and reputation |
| Shared enforcement | Redis counters/blocks with short timeout, circuit breaker and per-instance fallback |
| Infrastructure safety | Protected-range rejection on write and deployment-owned trusted-infrastructure exemptions |
| Policy audit | Before/after abuse writes with transactional audit rows and audited rollback |
| Control API | Helmet, CORS allow-list with credentials, trusted proxy setting |
| Containers | Non-root application users, `no-new-privileges` in Compose |
| Passwords | Argon2id with OWASP-interactive parameters |
| Sessions | Random tokens stored hashed, HTTP-only same-site cookies, idle/absolute expiry, rotation |
| CSRF | Session-bound token required on unsafe methods; constant-time comparison |
| Tokens | HMAC-peppered hashes for verification, reset and invitation tokens; single use |
| MFA | RFC 6238 TOTP, encrypted secrets, ±1 step window, hashed single-use recovery codes |
| Throttling | Database-backed per-email/IP failed-login windows in `LoginAudit` |
| Authorization | Static RBAC matrix; required permission declared per route |
| Tenant isolation | Session active-organization match plus database membership revalidation |
| Database | Prisma parameterization, UUID keys, organization foreign keys, forced row-level security |

## Non-controls (do not claim these)

- WAF and abuse enforcement are verified only against local origins and a single local Redis
  instance. There is no HA, multi-region or capacity proof.
- ASN/geographic metadata is operator-supplied and simulated; no GeoIP database or external
  reputation feed is contacted.
- During a Redis outage abuse enforcement degrades to per-instance counters and local blocks.
- The default AI provider is deterministic local rules (`simulated=true`). No external provider is
  called unless explicitly configured, and then only with redacted data and no tools.
- No outbound email delivery is configured; development token exposure is a local-only aid.
- Local development uses `.env`; the AWS target uses Secrets Manager and KMS, but that path is
  unverified (no live account).
- No TLS termination is included; local development uses HTTP.
- The Phase 2 dashboard still uses a client-only demo session and is not a security boundary.

## Phase 3 threat considerations

### Credential and token leakage

Passwords are hashed with Argon2id and never logged. Session, CSRF, verification, reset,
invitation and recovery tokens are stored only as keyed hashes. Cookies are HTTP-only;
`AUTH_EXPOSE_DEV_TOKENS` is the only path that returns raw tokens and is rejected in production.
The dashboard receives only `VITE_*` values.

### Session hijacking and fixation

Sessions rotate on login, MFA completion and privilege-changing operations. CSRF tokens are bound
to the session and required on every unsafe request. Revoking a session invalidates it
immediately, and password reset revokes all existing sessions.

### Cross-tenant access (IDOR)

Every organization route requires the requested organization to equal the session's active
organization, then reloads the membership from the database. Queries are scoped by
`organizationId`; IDs owned by another tenant resolve to `404`, not `403`, to avoid leaking
existence. Tests cover direct object references, tampered session organization values and
responses from another tenant's audit history.

### Privilege escalation

Role changes are checked against the caller's role. Admins cannot grant or modify `OWNER`, and the
last owner cannot be removed or demoted. Privileged roles must complete MFA before organization
access.

### Database compromise or application bugs

Organization-scoped tables use `ENABLE` and `FORCE ROW LEVEL SECURITY`. Policies key off
transaction-local `app.current_organization`, `app.current_user` and
`app.current_invitation_token`. The runtime role must be non-superuser and non-`BYPASSRLS`;
superusers bypass RLS even with `FORCE`. Tests verify that cross-tenant inserts and reads fail
under the runtime role.

### Login abuse

Failed logins are recorded in `LoginAudit` and throttled per email and IP over a configurable
window. Responses do not reveal whether an email exists. Registration and password reset use
generic responses.

### Log injection and correlation abuse

Incoming request IDs are accepted only when they match `^[a-zA-Z0-9._:-]{8,128}$`. Invalid values
are replaced, preventing newline or control-character injection into logs.

### Oversized requests

The gateway wraps request bodies with `http.MaxBytesReader` using `GATEWAY_MAX_BODY_BYTES`
(default 1 MiB). Exceeding the limit yields HTTP 413.

### Malformed security events

The event processor validates payloads with the shared Zod contract before persistence. Invalid
JSON or schema failures are written to the dead-letter list rather than partially stored.
Organization-scoped inserts run inside the RLS context.

### Dependency failure

Readiness probes report HTTP 503 when PostgreSQL or Redis is unavailable, so orchestrators can
withhold traffic. Liveness remains independent of dependencies.

## Required work before any production claim

1. Wire the real Phase 3 session into the dashboard and retire demo-only authorization in
   production builds.
2. Configure transactional email and remove development token exposure entirely.
3. Production WAF rule tuning, false-positive testing and bypass review beyond the local CRS
   fixture.
4. TLS termination and a reviewed secure-cookie/header policy.
5. Secret management and key rotation for token peppers, MFA encryption and the challenge HMAC
   secret.
6. Audit-log immutability and retention policy.
7. Dependency and container image scanning in CI.
8. Load, capacity, failover and multi-region testing for the edge WAF and abuse controls.
9. Backups, restore testing and disaster recovery.
10. Threat model review for each enabled enforcement path.

## Phase 15 verification status

Phase 15 tested the implementation against the threats above and added the missing operational
areas. The tenant data path held: authentication, session revocation, MFA, CSRF, RBAC, forced RLS,
cross-tenant read/write isolation, SQL injection resistance and stored XSS escaping all passed.
Gateway WAF, request-smuggling framing, host normalisation and SSRF policy validation also passed.

The following threats remain open and are release blockers:

| Threat | Finding | Report |
| --- | --- | --- |
| Public exposure of internal gateway handlers (`Host: 127.0.0.1`/`localhost`/`gateway`) | S-01 (Critical) | [Security audit](./phase15-security-audit.md#s-01--critical-internal-gateway-endpoints-reachable-through-the-public-listener) |
| Public Swagger/OpenAPI | S-02 (High) | [Security audit](./phase15-security-audit.md#s-02--high-public-swagger--openapi) |
| No global control-API rate limit | S-03 (High) | [Security audit](./phase15-security-audit.md#s-03--high-no-global-control-api-rate-limit) |
| Event processor exits on Redis loss | S-04 (High) | [Security audit](./phase15-security-audit.md#s-04--high-event-processor-crashes-when-redis-disappears) |
| Ingest returns 500 on dependency outage | S-05 (Medium) | [Security audit](./phase15-security-audit.md#s-05--medium-wrong-status-code-on-dependency-outage) |
| Private/link-local origins accepted at write time | S-06 (Medium) | [Security audit](./phase15-security-audit.md#s-06--medium-origin-validation-is-gateway-only) |
| Abuse challenge fails open without a secret | S-07 (Medium) | [Security audit](./phase15-security-audit.md#s-07--medium-abuse-challenge-fails-open) |
| Abuse identity depends on `X-Forwarded-For` trust | S-08 (Medium) | [Security audit](./phase15-security-audit.md#s-08--medium-spoofable-client-identity-for-abuse-counters) |
| Event recovery throughput collapse | S-09 (Medium) | [Security audit](./phase15-security-audit.md#s-09--medium-event-pipeline-recovery-throughput-collapse) |
| Runtime dependency advisories | S-10 (Low) | [Known vulnerabilities](./phase15-known-vulnerabilities.md) |

Operational consequences and recovery steps are in the
[DR plan](../deployment/phase15-disaster-recovery-plan.md) and
[incident response runbook](../deployment/phase15-incident-response-runbook.md). Deployment is
currently **NO-GO** per the
[production deployment checklist](../deployment/phase15-production-deployment-checklist.md#10-gono-go-summary).

## Reporting issues

Do not open a public issue containing real credentials or exploit details against a live system.
Provide a minimal reproduction with placeholder data.
