# Traffic-Abuse Protection (Phase 8)

Phase 8 adds distributed traffic-abuse protection to the ShieldX edge gateway: IP allow and
deny lists, CIDR matching, multi-scope rate limits, temporary blocks, stateless proof-of-work
challenges, IP reputation, operator-supplied ASN/geographic metadata, and shared enforcement
across gateway instances.

> This is a local, simulated implementation. It is not production-ready and makes no claim of
> production capacity, availability or bypass resistance. ASN/geo data is operator-supplied and
> marked simulated. No commercial GeoIP database, external threat feed or reputation provider is
> contacted.

## Scope

| Capability              | Behaviour                                                                                  |
| ----------------------- | ------------------------------------------------------------------------------------------ |
| Allow / deny lists      | IPv4/IPv6 literals and CIDR blocks per organization or website                              |
| Actions                 | `ALLOW`, `LOG`, `CHALLENGE`, `BLOCK`, `TEMPORARY_BLOCK`                                    |
| Rate limits             | Fixed-window counters scoped by IP, route, tenant, user identity or API-key identity        |
| Temporary blocks        | TTL-bound blocks in the shared store and in the policy snapshot                             |
| Challenge               | Stateless HMAC-signed SHA-256 proof of work; any instance sharing the secret can verify it  |
| Reputation              | Decaying Redis score with configurable challenge and block thresholds                       |
| ASN / geo metadata      | Operator-entered rows published into the snapshot; always presented as simulated            |
| Distribution            | Redis counters and blocks, per-instance local fallback, no database reads on the data path  |
| Audit / rollback        | Before/after documents for every write, rollback of IP lists, rate limits, blocks, metadata |

## Where policy lives

The control plane writes all rules to PostgreSQL and publishes a versioned JSON snapshot to
Redis. The gateway reads that snapshot on its refresh interval (and keeps the last-known-good
copy), so request handling never queries PostgreSQL.

Snapshot versions:

- v1 – host routing and headers.
- v2 – WAF policy (Phase 7).
- v3 – adds the per-host `abuse` block (Phase 8).

Gateways accept v1, v2 and v3 so a rolling deploy cannot disable protection. A v3 `abuse` block
contains:

```json
{
  "enabled": true,
  "allowList": [{ "value": "10.0.0.0/8", "action": "ALLOW", "reason": "Office" }],
  "denyList": [{ "value": "198.51.100.0/24", "action": "BLOCK", "reason": "Abusive network" }],
  "temporaryBlocks": [{ "value": "203.0.113.9", "action": "TEMPORARY_BLOCK", "expiresAt": "..." }],
  "rateLimits": [
    {
      "id": "...",
      "name": "Login burst",
      "pathPattern": "/login",
      "scope": "IP",
      "keySource": "",
      "threshold": 20,
      "windowSeconds": 60,
      "action": "CHALLENGE",
      "temporaryBlockSeconds": 300,
      "priority": 10
    }
  ],
  "metadata": [{ "cidr": "203.0.113.0/24", "asn": "AS64500", "simulated": true }],
  "reputation": { "enabled": true, "challengeScore": 60, "blockScore": 85, "ttlSeconds": 3600 },
  "challenge": { "enabled": true, "difficulty": 3, "ttlSeconds": 900 },
  "trustedInfrastructure": [],
  "revision": "..."
}
```

`trustedInfrastructure` is intentionally populated from the gateway deployment, not from
customer-controlled rows. The control plane publishes an empty list; each gateway always exempts
its own `GATEWAY_TRUSTED_INFRASTRUCTURE` ranges.

## Evaluation order

For every request the gateway resolves the client address, then evaluates in this order:

1. **Deployment trusted infrastructure** – always allowed and marked exempt.
2. **Allow list** – always allowed.
3. **Reputation** – a score at or above the block threshold is `BLOCK`; at or above the
   challenge threshold is `CHALLENGE`.
4. **Temporary blocks** – snapshot entries first, then the shared Redis block key.
5. **Deny list** – returns the configured action (`LOG`, `CHALLENGE`, `BLOCK`,
   `TEMPORARY_BLOCK`).
6. **Rate limits** – rules ordered by ascending priority; the first matching rule that exceeds
   its threshold decides the action.
7. **Allow** – no abuse rule matched.

WAF inspection runs after abuse inspection. A request blocked by abuse never reaches Coraza or the
origin.

## Client identity and trusted proxies

The gateway does not trust arbitrary `X-Forwarded-For` headers. It walks the forwarding chain
from the socket peer using `GATEWAY_TRUSTED_PROXIES` and takes the first address outside the
trusted set. Direct clients use their socket address.

Rate-limit scopes:

| Scope     | Counter key                                                              |
| --------- | ------------------------------------------------------------------------ |
| `IP`      | Client address                                                           |
| `ROUTE`   | Client address plus request path                                         |
| `TENANT`  | Organization id                                                          |
| `USER`    | Hash of `header:<name>`, `cookie:<name>` or the bearer token             |
| `API_KEY` | Hash of `header:<name>`, `cookie:<name>` or the bearer token             |

`USER` and `API_KEY` rules require a `keySource`. Identity values are hashed with SHA-256 before
they become a Redis bucket key. They are used only for abuse bucketing — never for
authentication or authorization — and are not logged.

## Distributed counters and degraded modes

Rate counters, reputation scores and temporary blocks live in Redis so every gateway instance
sees the same state.

- **Fixed window:** a Lua script performs `INCRBY` and sets the TTL on the first increment. The
  counter and expiry update atomically.
- **Short timeout:** Redis calls are bounded by `GATEWAY_ABUSE_REDIS_TIMEOUT_MS` (default 75 ms).
- **Circuit breaker:** after three consecutive Redis failures the store stops calling Redis for
  five seconds and uses an in-process fallback.
- **Fail-open to local enforcement:** if Redis is unavailable the request is still evaluated
  against the snapshot and per-instance counters. The gateway does not return errors or stop
  enforcing because the shared store is slow.

This means enforcement during a Redis outage is per-instance rather than global. `/health/abuse`
reports `degraded`, `store.circuitOpen`, `store.localOperations` and the last safe error string.

## Challenge flow

A `CHALLENGE` action returns a proof-of-work rather than a CAPTCHA.

1. `GET /.well-known/shieldx-challenge` on the protected host returns a token, nonce, difficulty,
   expiry and algorithm (`sha256-leading-hex-zeros`).
2. The browser finds a solution whose `SHA-256(nonce + solution)` starts with `difficulty`
   hexadecimal zero characters.
3. `POST /.well-known/shieldx-challenge` with `{ "token", "solution" }` sets the HttpOnly
   `shieldx_challenge` cookie when the proof and client address match.
4. Later requests carrying a valid cookie pass the challenge rule.

The token is an HMAC-signed payload containing the client-address hash, expiry, difficulty and
nonce. Because verification is stateless, a token issued by one instance is valid on every
instance that shares `GATEWAY_ABUSE_CHALLENGE_SECRET`. Treat that secret as a deployment secret
and rotate it to invalidate outstanding tokens.

If no secret is configured, challenge-required requests **fail open**, the gateway logs the
misconfiguration, emits a `challenge_unavailable` event and reports degraded challenge support in
`/health/abuse`. Other actions keep working.

## Protected infrastructure

Loopback, RFC 1918, link-local, CGNAT and unique-local ranges must never be denied by a customer.
This is enforced in two independent places:

- The write API rejects a blocking allow/deny or temporary-block entry that intersects a protected
  range (`422 VALIDATION_ERROR`, field `value`).
- The snapshot builder re-checks rows before publication, so a row that predates validation is
  dropped and reported in the publisher's `rejected` list.
- The gateway also exempts its own `GATEWAY_TRUSTED_INFRASTRUCTURE` CIDRs at request time.

Allow entries may reference private ranges, because an operator may explicitly trust their own
infrastructure.

## ASN and geographic metadata

Phase 8 ships no commercial GeoIP database. `ip_metadata` rows are entered by an operator (or
seeded for the demo) and every row defaults to `simulated: true`. The gateway copies the flag
into abuse event metadata and `/health/abuse` always states that geo data is simulated. Do not
treat this metadata as authoritative intelligence.

## Control-plane API

All routes are organization-scoped, require the normal session, CSRF and RBAC checks, and run
inside a transaction that sets the RLS organization context.

| Resource         | Route prefix                                      | Permissions                               |
| ---------------- | ------------------------------------------------- | ----------------------------------------- |
| IP lists         | `/api/organizations/:orgId/ip-lists`              | `ip_list:read`, `ip_list:write`            |
| Rate limits      | `/api/organizations/:orgId/rate-limits`           | `rate_limit:read`, `rate_limit:write`      |
| Temporary blocks | `/api/organizations/:orgId/temporary-blocks`      | `rate_limit:read`, `rate_limit:write`      |
| IP metadata      | `/api/organizations/:orgId/ip-metadata`           | `ip_list:read`, `ip_list:write`            |
| Rollback         | `POST /api/organizations/:orgId/abuse/rollback`   | resource write permission                  |
| Audit            | `/api/organizations/:orgId/audit-logs`            | `audit:read`                               |

Policy-level abuse settings (`trafficProtectionEnabled`, `reputationChallengeScore`,
`reputationBlockScore`, `reputationTtlSeconds`, `challengeDifficulty`, `challengeTtlSeconds`) are
part of policy create, update, dry-run validation, version documents and rollback.

Legacy Phase 4 clients may still send `type` on IP lists; it is mirrored into `action`. PATCH
schemas deliberately omit create-time defaults so changing one field does not reset unrelated
fields.

## Audit and rollback

Every abuse write appends an `audit_logs` row in the same transaction as the change. Metadata
contains the stable resource id and `before`/`after` documents (omitted where they do not apply).
Credentials and raw identity values are never recorded.

`POST .../abuse/rollback` with `{ "auditId" }` restores the `before` document when one exists and
deletes the resource for a create audit entry. Rollback is itself audited. Rows are restored or
deleted only inside the caller's organization.

## Configuration

| Variable                          | Default                    | Purpose                                                       |
| --------------------------------- | -------------------------- | ------------------------------------------------------------- |
| `REDIS_URL`                       | `redis://localhost:6379/0` | Shared counters, blocks and reputation                        |
| `GATEWAY_ABUSE_REDIS_TIMEOUT_MS`  | `75`                       | Per-call Redis timeout (10–2000 ms)                           |
| `GATEWAY_ABUSE_CHALLENGE_SECRET`  | empty                      | Shared HMAC secret; at least 16 characters when set           |
| `GATEWAY_TRUSTED_INFRASTRUCTURE`  | `127.0.0.1/32,::1/128`     | Deployment ranges always exempt from abuse rules              |
| `GATEWAY_INSTANCE_ID`             | `gateway`                  | Instance name shown in `/health/abuse`                        |
| `GATEWAY_TRUSTED_PROXIES`         | `127.0.0.1/32,::1/128`     | Proxies allowed to supply the client address                  |

## Health and diagnostics

`GET /health/abuse` returns the abuse status and non-sensitive counters: evaluations, blocks,
challenges, temporary blocks, Redis fallbacks, host count, store health, challenge availability
and instance id. `GET /health/policy` reports the snapshot version/source, last success, last
error and staleness. Service info includes the supported abuse scopes, actions and store mode.

Abuse decisions add response headers such as `X-ShieldX-Abuse-Action`, `X-ShieldX-Abuse-Rule`,
`X-ShieldX-Abuse-Score` and `Retry-After`. Blocked responses never include customer credentials
or request headers.

## Verification

Control plane:

```bash
TEST_DATABASE_URL="postgresql://shieldx_app:...@localhost:55432/shieldx_test?schema=public" \
TEST_ADMIN_DATABASE_URL="postgresql://shieldx:...@localhost:55432/shieldx_test?schema=public" \
npm test --workspace @shieldx/control-api
```

`apps/control-api/test/phase8.integration.spec.ts` covers IP-list CRUD and protected-range
rejection, rate-limit scopes and identity sources, temporary blocks, simulated metadata,
before/after audit and rollback, snapshot v3 assertions (including stale protected rows) and
tenant isolation.

Gateway:

```bash
cd apps/gateway
PATH="$HOME/.local/go/bin:$PATH" GOPATH="$HOME/.local/gopath" GOTOOLCHAIN=local go test ./...
```

`internal/abuse/distributed_test.go` starts two managers with separate local state that share a
real Redis instance (skipped when Redis is unreachable) and proves shared rate counters, shared
reputation, temporary-block propagation and cross-instance challenge tokens.

Two-process check:

```bash
bash scripts/test-distributed-abuse.sh
```

The script starts two real gateway processes sharing an isolated Redis database and the published
snapshot, then verifies that a shared counter trips across instances, both instances enforce a
shared temporary block, and both report Redis-backed health. It is a local simulated check only.

## Known limitations

- No production readiness claim: capacity, high availability, multi-region consistency and
  adversarial proof-of-work resistance are unverified.
- Redis is a single local instance in this build; there is no cluster or replication testing.
- ASN/geo metadata is manual and simulated; no GeoIP database or external reputation feed exists.
- Fixed windows allow a burst at a window boundary; this is intentional and documented rather
  than hidden.
- During a Redis outage enforcement degrades to per-instance counters and local blocks.
- The dashboard does not yet consume these APIs; its Phase 2 screens remain demo data.
- No IPv6 extension-header or exotic transport analysis beyond the address family supported by
  the IP parser.
