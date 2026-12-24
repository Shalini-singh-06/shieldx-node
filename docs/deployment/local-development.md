# Local Development Deployment

Target environment: a single local workstation. No production hardening is implied.

## 1. Prepare environment

```bash
cd /home/jabit/Desktop/shieldx
cp .env.example .env
```

All values in `.env.example` are local placeholders. Replace `POSTGRES_PASSWORD` if the database
port is exposed beyond your machine.

## 2. Install dependencies

```bash
npm install
npm run db:generate
```

For the Python service:

```bash
cd apps/ai-service
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cd ../..
```

## 3. Start data stores

```bash
docker compose up -d postgres redis
docker compose ps
```

Both services have health checks. Wait for `healthy` before running migrations.

## 4. Apply the database schema

```bash
npm run db:migrate
```

For a non-interactive apply:

```bash
npm run db:deploy
```

Phase 3/4/5 row-level security requires the API to connect as a non-superuser role without
`BYPASSRLS`. Create it once and grant DML after migrations:

```bash
psql "$ADMIN_DATABASE_URL" -c "CREATE ROLE shieldx_app LOGIN PASSWORD 'choose-a-local-password';"
psql "$ADMIN_DATABASE_URL" -v app_role=shieldx_app -f scripts/grant-rls-role.sql
```

Then point `DATABASE_URL` at `shieldx_app`. If PostgreSQL is not available through Docker, a local
cluster works too:

```bash
initdb -D /tmp/shieldx-pg/data
pg_ctl -D /tmp/shieldx-pg/data -o "-p 5432 -k /tmp" -l /tmp/shieldx-pg/server.log start
createdb -h localhost -p 5432 shieldx
DATABASE_URL="postgresql://shieldx@localhost:5432/shieldx?schema=public" npm run db:deploy
```

## 5. Start services

Terminal A – dashboard, control API, event processor:

```bash
npm run dev
```

Terminal B – AI service:

```bash
npm run dev:ai
```

Terminal C – gateway:

```bash
npm run dev:gateway
```

## 6. Verify

```bash
curl -s http://localhost:3000/health/ready
curl -s http://localhost:3001/health/ready
curl -s http://localhost:8000/health/ready
curl -s http://localhost:8080/readyz
npm run test:integration
```

Open <http://localhost:5173>. The dashboard reports control-API readiness. A red indicator means
the API or its dependencies are unavailable, not that an attack was detected.

Phase 4 exposes OpenAPI docs at <http://localhost:3000/api/docs> (JSON at `/api/docs-json`).
Verify migrations and tenant scoping on a disposable database:

```bash
DATABASE_URL="postgresql://shieldx@localhost:5432/shieldx?schema=public" npm run db:deploy
cd packages/database
npx prisma migrate diff \
  --from-url "$DATABASE_URL" \
  --to-schema-datamodel prisma/schema.prisma \
  --exit-code
```

`migrate diff` must report `No difference detected.` Then run the control-API integration suites;
they cover Phase 3 auth/RLS, Phase 4 CRUD, viewer denial, audit logging, versioning and
cross-tenant isolation, plus the Phase 5 onboarding workflow and SSRF guards. Use only a
disposable test database, because the suites reset tenant-owned rows:

```bash
TEST_DATABASE_URL="postgresql://shieldx_app:...@localhost:5432/shieldx_test?schema=public" \
TEST_ADMIN_DATABASE_URL="postgresql://shieldx:...@localhost:5432/shieldx_test?schema=public" \
npm test --workspace @shieldx/control-api
```

The Phase 5 suite injects a deterministic fake network probe, so it does not resolve real DNS or
contact real origins. Certificate issuance is simulated locally: no public certificate authority
is contacted and issued certificates are not publicly trusted. Set `ONBOARDING_*` values in
`.env` to change the CNAME target, probe timeout, allowed origin ports, credential-encryption key,
simulated issuer or TLS validity; see `.env.example`.

To exercise onboarding manually, create a website and drive
`/api/organizations/:orgId/websites/:id/onboarding` from the OpenAPI page. With the default probe,
verification tokens must be published in real DNS, and origin hostnames must resolve to public
addresses on an allowed port.

## 7. Full container deployment

```bash
docker compose --profile apps up --build
```

This builds the dashboard, control API, event processor, AI service and gateway images. All
application containers run as non-root users.

## 8. Isolated WAF verification with OWASP Juice Shop

Phase 7 verification uses a locally hosted OWASP Juice Shop instance as a deliberately vulnerable
origin. All traffic stays on loopback; do not point these checks at a third-party site.

```bash
# 1. Start an isolated Juice Shop build on 127.0.0.1:3010
#    (use the node20 release asset with Node 20)
PORT=3010 node /path/to/juice-shop/build/app

# 2. Seed the isolated gateway host (WAF ENFORCE) and publish the snapshot
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f scripts/seed-gateway-juice.sql
DATABASE_URL="$DATABASE_URL" REDIS_URL="$REDIS_URL" npx tsx \
  apps/control-api/src/gateway/publish-once.ts

# 3. Run the end-to-end check through the gateway
npm run test:waf:juice
```

The check verifies that legitimate Juice Shop pages and product searches pass, while controlled
SQL injection, XSS, path traversal, command injection, LFI, RFI and scanner traffic are blocked
with `X-ShieldX-WAF-Blocked`. It also exercises MONITOR and SIMULATE semantics through the
internal draft-rule test endpoint, so the live policy is not modified.

## 9. Distributed traffic-abuse enforcement (Phase 8)

Phase 8 publishes snapshot version 3, which adds a per-host `abuse` block to the gateway policy.
The gateway needs a shared Redis instance for cross-instance counters and a challenge secret for
`CHALLENGE` actions:

```bash
cd apps/gateway
REDIS_URL="$REDIS_URL" \
GATEWAY_ABUSE_REDIS_TIMEOUT_MS=75 \
GATEWAY_ABUSE_CHALLENGE_SECRET="local-demo-challenge-secret-0123456789" \
GATEWAY_TRUSTED_INFRASTRUCTURE="127.0.0.1/32,::1/128" \
GATEWAY_INSTANCE_ID="gateway-local" \
go run ./cmd/gateway
```

Seed the demo abuse rules and publish the v3 snapshot:

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f scripts/seed-gateway-demo.sql
DATABASE_URL="$DATABASE_URL" REDIS_URL="$REDIS_URL" npx tsx \
  apps/control-api/src/gateway/publish-once.ts
```

Verify shared enforcement across two real gateway processes:

```bash
bash scripts/test-distributed-abuse.sh
```

The script copies the published snapshot into an isolated Redis database, starts two gateways on
`:18081` and `:18082`, and proves that a shared rate counter trips across instances, both
instances enforce a shared temporary block, and each reports Redis-backed `/health/abuse` with a
distinct instance id. It is a local simulated check only; it makes no availability or capacity
claim. Set `TEST_IP` if the seeded denylist covers the default test address.

The full behaviour, evaluation order, degraded modes, challenge flow and limitations are in
[traffic-abuse protection](../security/traffic-abuse-protection.md).

## Troubleshooting

| Symptom                      | Check                                                                |
| ---------------------------- | -------------------------------------------------------------------- |
| Control API exits at startup | `DATABASE_URL` and `REDIS_URL` must be valid and reachable           |
| Readiness returns 503        | PostgreSQL/Redis health; container logs                              |
| Dashboard shows Unavailable  | Control API is not running or CORS/URL is wrong                      |
| Gateway readiness fails      | `CONTROL_API_URL` and `AI_SERVICE_URL` must resolve from the gateway |
| Prisma client missing        | Run `npm run db:generate`                                            |
| Migration fails              | Ensure PostgreSQL is healthy and `DATABASE_URL` points at it         |

## Stop

```bash
npm run docker:down
```

Local volumes for PostgreSQL and Redis are retained unless removed explicitly.
