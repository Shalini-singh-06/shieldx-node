# Technology Decisions

Each decision below records the Phase 1 choice, the reason, and the cost accepted.

## TypeScript monorepo with npm workspaces

**Decision:** One repository with `apps/*` and `packages/*`, managed by npm workspaces.

**Why:** Shared contracts stay versioned with the services that use them. A single install and
script entry point keep local development simple without introducing a second package manager.

**Cost:** Root scripts must build packages before apps. Docker images copy workspace manifests
explicitly to keep layer caching predictable.

## React 19 + Vite 7 + Tailwind 3

**Decision:** React with the Vite dev server and Tailwind CSS 3.

**Why:** Vite provides fast startup and a small production build. React 19 is the current stable
line. Tailwind 3 is pinned because its configuration and PostCSS integration are mature and
well-understood; a major Tailwind upgrade is deferred.

**Cost:** The dashboard is a static SPA; authentication and routing are future work. Tailwind 3
will need a planned migration later.

## NestJS 11 for the control API

**Decision:** NestJS on Express with `@nestjs/config`.

**Why:** Dependency injection and module boundaries fit a growing control plane. Configuration is
validated once at startup through the same Zod schema used by tests.

**Cost:** More structure than a minimal Express service. Decorator metadata requires
`experimentalDecorators` and `emitDecoratorMetadata`.

## Prisma 6 with PostgreSQL 16

**Decision:** Prisma for schema and migrations against PostgreSQL.

**Why:** A typed client and reviewable SQL migrations cover the tenant/event/policy model. UUID
primary keys and explicit indexes support multi-tenant queries.

**Cost:** Prisma client generation is a build step; Docker builds must generate it. Complex
analytical queries may later need raw SQL.

## Go 1.23 gateway

**Decision:** A standalone Go HTTP gateway using `net/http` and `httputil.ReverseProxy`.

**Why:** Low overhead, predictable concurrency, and a natural place to add request inspection
later. Standard-library proxying kept the initial dependencies small, then Phase 7 added Coraza
and Phase 8 added the abuse package.

**Cost:** The gateway now owns two security-sensitive code paths (Coraza/CRS and abuse
enforcement) that require ongoing rule tuning, false-positive review and load testing. The
current build is verified locally, not in production.

## FastAPI + Pydantic Settings

**Decision:** FastAPI with Pydantic Settings for the AI service.

**Why:** Typed configuration, automatic request validation and an OpenAPI surface suit a future
analysis API. Phase 1 exposes health and service metadata only.

**Cost:** Python packaging is separate from npm; the Docker image installs pinned requirements.
No model provider is configured, so no analysis endpoint exists yet.

## Redis list as the Phase 1 event queue

**Decision:** `LPUSH`/`BLPOP` on a Redis list with a dead-letter list.

**Why:** Minimal operational overhead for a runnable worker scaffold, and Redis is already needed
for caching.

**Cost:** Lists lack consumer groups, acknowledgements and replay. Phase 2 should move to Redis
Streams or a dedicated broker before relying on at-least-once delivery.

## Zod for shared contracts

**Decision:** Zod schemas for environment validation, health payloads, security events and
policies.

**Why:** One runtime validator works in Node, tests and the browser build, and derived TypeScript
types prevent contract drift.

**Cost:** Schemas add bundle weight to the dashboard; only public configuration and shared health
types should be imported there.

## Pino + slog + Python JSON logging

**Decision:** Structured JSON logs in every service with a common field envelope.

**Why:** Log aggregation does not require per-language parsing rules. Redaction is defined in one
place for Node services.

**Cost:** Three logging implementations must stay aligned by convention rather than by a shared
library. Tests assert the envelope for Node services.

## Security headers and request IDs at the gateway

**Decision:** Apply headers, body limits, correlation IDs and timeouts in the Go gateway.

**Why:** Centralizing these concerns avoids duplicating them in every upstream service. Validating
incoming request IDs prevents log injection.

**Cost:** The control API and AI service must still be safe when reached directly in development.
CORS is therefore configured per service rather than assumed from the gateway.

## Coraza/CRS WAF integration

**Decision:** Embed Coraza v3 with the OWASP Core Rule Set in the gateway, driven by a versioned
policy snapshot (v2+). Modes are `MONITOR`, `SIMULATE` and `ENFORCE`; the gateway also accepts
older snapshot versions so a rolling deploy cannot disable inspection.

**Why:** The ruleset is mature and local, and the snapshot keeps the request path free of
database queries. `MONITOR` and `SIMULATE` let operators evaluate rules before blocking.

**Cost:** False positives, rule ordering and anomaly thresholds require per-site tuning. The
local verification uses OWASP Juice Shop and is not a production assurance or a bypass-resistance
claim. Rule and CRS updates must be reviewed deliberately.

## Redis-backed distributed abuse enforcement

**Decision:** Store Phase 8 rate counters, temporary blocks and reputation scores in Redis behind
a short timeout and circuit breaker, with a bounded per-instance fallback. Challenges are
stateless HMAC-signed proofs of work. Policy arrives in snapshot v3; the request path never reads
PostgreSQL.

**Why:** Multiple gateway instances must share counters and blocks, and the data plane must not
fail or stall when Redis is slow. Stateless challenge tokens avoid per-client storage and work
across instances that share a secret.

**Cost:** During a Redis outage enforcement degrades to per-instance counters and local blocks.
Fixed windows permit boundary bursts. ASN/geographic metadata is operator-supplied and simulated;
no GeoIP provider is integrated. Production capacity and multi-region behaviour are untested.
