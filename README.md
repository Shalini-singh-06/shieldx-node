# ShieldX Backend (`shieldx-node`)

Node.js backend for the ShieldX security platform: the control plane API, the
security event ingestion worker, and the shared data/contracts packages.

The browser UI lives in the sibling `shieldx-front` repository and talks to this
project only over HTTP.

## Repository layout

```
apps/
  control-api/        NestJS control plane API (auth, RBAC, incidents, reports)
  event-processor/    Redis-backed event ingestion worker -> PostgreSQL
packages/
  database/           Prisma schema, migrations, PostgreSQL/Redis clients
  event-pipeline/     Event bus, dedupe, correlation, ClickHouse/Kinesis adapters
  shared-types/       Shared domain types and API contracts
  security-contracts/ Versioned security event schemas
  observability/      Logging and metrics helpers
scripts/              Bootstrap, RLS grants, local demo seed data
tests/                Repository-level security baseline and health smoke tests
docs/                 Architecture and phase/security documentation
```

## Requirements

- Node.js 20.20.x (see `.nvmrc`)
- PostgreSQL 16 (`docker compose up -d postgres` or a local server)
- Redis 7 (`docker compose up -d redis`)
- Optional: Docker for container builds

## Setup

```bash
cp .env.example .env          # local-only defaults; never commit real secrets
bash scripts/bootstrap.sh     # npm install + prisma generate
npm run db:migrate            # apply migrations to your database
npm run dev                   # control API :3000 + event processor
```

If you prefer manual steps: `npm install`, `npm run db:generate`,
`npm run db:migrate`, `npm run dev`.

## Environment

Everything is configured through `.env` (see `.env.example`). Key groups:

- `DATABASE_URL`, `REDIS_URL` — PostgreSQL and Redis connections
- `AUTH_*` — session cookies, CSRF, MFA encryption key
- `CONTROL_API_*`, `CORS_ORIGINS`, `TRUST_PROXY` — HTTP listener and proxy trust
- `GATEWAY_INTERNAL_*` — internal token used for gateway telemetry ingestion
- `INCIDENT_EVIDENCE_SIGNING_SECRET` — evidence signing (falls back to the MFA key)
- `SMTP_*`, `SLACK_*`, `TEAMS_*`, `WEBHOOK_*` — notification providers

Production requires the signing secret and real provider credentials; the local
defaults simulate delivery.

## Scripts

| Command | Purpose |
| --- | --- |
| `npm run build` | Build all packages and both apps |
| `npm run build:packages` | Build only `packages/*` |
| `npm run dev` | Run control API (watch) and event processor together |
| `npm start` | Run the built control API |
| `npm run typecheck` | Type-check every workspace |
| `npm run test` | Workspace tests plus repository-level tests |
| `npm run test:integration` | Health smoke test against a running API |
| `npm run lint` / `npm run format` | ESLint / Prettier |
| `npm run db:generate` | Prisma client generation |
| `npm run db:migrate` | `prisma migrate dev` |
| `npm run db:deploy` | `prisma migrate deploy` (production) |
| `npm run db:studio` | Prisma Studio |
| `npm run docker:infra` | Start Postgres and Redis containers |
| `npm run docker:apps` | Build and run the API and processor containers |

Tests for the control API use Jest:

```bash
npx jest --config apps/control-api/jest.config.cjs --runInBand --forceExit
```

The full suite can leave open handles (Redis/DB connections), so `--forceExit` is
required after the tests report.

## API overview

- Base path `/api`, version header `x-api-version: 1`
- Cookie session (`shieldx_session`) with CSRF (`x-csrf-token` /
  `shieldx_csrf`) required for mutations
- OWNER/ADMIN actions require MFA
- Organisation isolation is enforced by PostgreSQL row-level security using
  `app.current_organization`
- Modules include auth/session, organisations and RBAC, assets, vulnerabilities,
  incidents (lifecycle, timeline, tasks, evidence, reports, SLA), security events,
  notifications and integrations, security health, executive dashboards

See `docs/` for phase-by-phase architecture and security notes. Incident
management is documented in `docs/security/phase16-incident-management.md`.

## Containers

`docker-compose.yml` runs `postgres`, `redis`, and (with the `apps` profile)
`control-api` and `event-processor`. Both Dockerfiles build the workspace packages
first, then the target application.

## Scope note

This repository is the Node backend only. The Go edge gateway, Python AI service,
cloud infrastructure (Terraform) and CI workflows are intentionally not included;
`GATEWAY_INTERNAL_*` remains so an external gateway can publish telemetry. How an
external gateway publishes events to the collector is documented in
`docs/integrations/external-gateway-telemetry.md`. Outbound
notifications and evidence malware scanning run locally in simulated mode until
real providers are configured.
