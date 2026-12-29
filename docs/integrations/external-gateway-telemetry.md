# External Gateway Telemetry Integration

How a gateway that lives **outside** this repository publishes telemetry to
ShieldX, and how that telemetry becomes Website Activity Logs and security
events.

The Go edge gateway is not part of this repository (see README → *Scope note*).
Any producer — the ShieldX gateway, an existing reverse proxy, a CDN edge
worker, a WAF appliance — can publish events through the collector endpoint
described here. The collector is the only write path into the event pipeline.

---

## 1. At a glance

```
External gateway
   │  POST /api/internal/events/ingest
   │  Authorization: Bearer <EVENT_INGEST_TOKEN>
   │  body: one batch of v2 events (max 500)
   ▼
Control API (collector)
   │  contract validation, tenant checks, gateway consistency,
   │  rate limits, batch idempotency
   ▼
Event bus (Kinesis in production, Redis Streams locally)
   ▼
Event processor
   │  security_events row + activity_logs row in one transaction,
   │  incident correlation and linking
   ▼
PostgreSQL  →  Monitoring → Activity Logs, Security Events, Incidents
```

---

## 2. Credentials and configuration

| Setting | Where | Meaning |
| --- | --- | --- |
| `EVENT_INGEST_TOKEN` | ShieldX `.env` / secret manager | Shared bearer token for the collector. Required; the API refuses to start without it. |
| `EVENT_INGEST_MAX_BATCH` | ShieldX | Maximum events per request (default `500`, hard contract ceiling `500`). |
| `EVENT_INGEST_RATE_LIMIT_PER_MINUTE` | ShieldX | Platform-wide events per minute (default `6000`). |
| `EVENT_INGEST_TENANT_RATE_LIMIT_PER_MINUTE` | ShieldX | Events per organisation per minute (default `3000`). |
| `EVENT_DEDUP_TTL_SECONDS` | ShieldX | How long a `batchId` is remembered for idempotency (default `900`). |

The gateway needs only the base URL and the token. It never needs a database
connection, a user session or a CSRF token: the collector is a service-to-service
endpoint and authenticates with the bearer token alone.

---

## 3. Endpoint

```
POST {SHIELDX_API_BASE_URL}/api/internal/events/ingest
Authorization: Bearer <EVENT_INGEST_TOKEN>
Content-Type: application/json
```

**Accepted → `202`**

```json
{ "batchId": "0b6f2c1e-6b1a-4f0e-9e0d-2a1f3a4b5c6d", "accepted": 2, "duplicates": 0 }
```

`accepted: 0, duplicates: <n>` means this `batchId` was already received and
processed within the deduplication window. That is a success: do **not** retry
with new ids unless the events themselves are new.

---

## 4. Batch shape

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `schemaVersion` | `2` | yes | Defaults to `2` when omitted, but send it explicitly. |
| `batchId` | UUID | yes | Unique per batch. Reusing it deduplicates the whole batch. |
| `gatewayId` | string, 1–128 | yes | Identifies the sending gateway. **Every event in the batch must carry the same value.** |
| `sentAt` | ISO 8601 with offset | yes | When the gateway posted the batch. |
| `events` | array, 1–500 | yes | Event ids must be unique inside a batch. |

Example:

```json
{
  "schemaVersion": 2,
  "batchId": "0b6f2c1e-6b1a-4f0e-9e0d-2a1f3a4b5c6d",
  "gatewayId": "edge-fra-01",
  "sentAt": "2026-12-29T09:15:22.481+01:00",
  "events": [
    {
      "schemaVersion": 2,
      "eventId": "evt-2026-12-29-000481",
      "organizationId": "8e8729db-160b-41f0-8abd-037e70d2f7ae",
      "websiteId": "489896fb-bb28-4fc9-8076-679d5384b4a9",
      "occurredAt": "2026-12-29T09:15:21.317+01:00",
      "requestId": "req-9f2b71",
      "sourceIp": "203.0.113.44",
      "category": "SQL Injection",
      "ruleId": "942100",
      "severity": "high",
      "action": "block",
      "gatewayId": "edge-fra-01",
      "method": "POST",
      "path": "/api/checkout",
      "statusCode": 403,
      "actionReason": "CRS rule 942100 matched: SQL injection pattern",
      "responseAt": "2026-12-29T09:15:21.359+01:00",
      "durationMs": 42,
      "respondingService": "shieldx-gateway",
      "metadata": { "rule_name": "REQUEST-942-APPLYING-PROTECTION-RULES" }
    }
  ]
}
```

### Event fields

Required: `eventId`, `organizationId`, `occurredAt`, `requestId`, `sourceIp`,
`ruleId`, `severity`, `action`, `gatewayId`.

Optional but strongly recommended — these are what make Activity Logs useful:

| Field | Type | Effect in ShieldX |
| --- | --- | --- |
| `websiteId` | UUID | Ties the event to a website, enabling per-website activity history. Must belong to the same organisation. |
| `method`, `path` | string | Shown in search and used for correlation context. Paths should have query strings scrubbed before sending. |
| `statusCode` | int 100–599 | Displayed as *Response status*. Never used to infer the action. |
| `actionReason` | string 1–500 | Displayed as *Action reason*. Only the source can supply it. |
| `responseAt` | ISO 8601 | *Response timestamp* in the detail view. |
| `durationMs` | int 0–600000 | *Response time*. `requestAt` is derived as `responseAt − durationMs`. |
| `respondingService` | string 1–160 | *Responding service* column source. |
| `metadata` | object | Trace fields only. Sensitive keys are stripped by the contract. |

`action` values and how they surface:

| `action` | Activity Logs label | Meaning |
| --- | --- | --- |
| `allow` | Allowed | The request was allowed |
| `block` | Blocked | The request was blocked |
| `challenge` | Reported | Challenged, no allow/block decision |
| `log` | Reported | Observed and logged only |

Omitting `action` is not possible — it is required. If a producer genuinely has
no decision, send `log` and explain it in `actionReason`.

---

## 5. Validation and error responses

| Status | Code | When | Gateway action |
| --- | --- | --- | --- |
| `202` | — | Batch accepted or already processed | Done |
| `401` | `AUTHENTICATION_REQUIRED` | Missing or wrong bearer token | Fix credentials; do not retry blindly |
| `422` | `VALIDATION_ERROR` | Contract violation: bad field, duplicate `eventId` in batch, `gatewayId` mismatch, unknown `organizationId`, `websiteId` outside the organisation, batch too large | Do not retry the same payload; log it and drop or fix |
| `429` | `RATE_LIMITED` | Global or per-organisation minute limit exceeded; response carries `retryAfterSeconds` | Back off for the given seconds, then retry |
| `503` | `DEPENDENCY_UNAVAILABLE` | ShieldX dependency (Redis/Postgres) briefly down; response carries `retryAfterSeconds` | Retry with the **same** `batchId` after the delay |

Validation details are returned as a list of `{ path, message }`, so a gateway
can log exactly which field was rejected.

### Retry rules

- Retry only `429` and `503`, and network failures.
- Reuse the same `batchId` and the same `eventId`s when retrying, so at most one
  copy is processed.
- Use exponential backoff (for example 1 s, 2 s, 4 s, 8 s, capped at 60 s) with
  jitter, and drop the batch after a bounded number of attempts; do not queue
  events forever.
- A batch that fails validation must never be retried unchanged — it will fail
  every time.

---

## 6. Behaviour inside ShieldX

- **Activity Logs** — each accepted event becomes one row: website, request and
  response timestamps, duration, status, reported action, source-reported
  reason, responding service and `dataSource = gateway`. The row is written in
  the same transaction as the security event, so the two can never disagree.
- **Security events** — the same event feeds the security event list, filters
  and executive dashboards.
- **Incidents** — non-allow events are correlated within the configured window
  and grouped into incidents; the activity row then shows the related incident
  number as a link.
- **Idempotency** — `batchId` deduplicates whole batches for the TTL window;
  `eventId` deduplicates individual events permanently. Redelivery is safe.

---

## 7. Privacy rules the gateway must follow

The contract stores only what is listed above. Producers must not send:

- request or response bodies,
- cookies, `Authorization` headers or session tokens,
- credentials, cards or any payment data,
- full query strings carrying personal data (scrub them in the gateway).

`metadata` is intended for trace fields such as `rule_name`, `ruleId` or a
`traceId`. Sensitive keys are stripped by the contract, but the gateway should
not send them in the first place.

---

## 8. Minimal producer checklist

1. Buffer events locally and send them in batches (≤ 500, typically every 1–5 s).
2. Generate `eventId` per observed request; keep it stable across retries.
3. Generate a fresh `batchId` per batch; reuse it only when retrying that batch.
4. Include `websiteId` where known, plus `actionReason`, `responseAt`,
   `durationMs` and `respondingService` when you have them.
5. Send `Content-Type: application/json` and the bearer token.
6. Treat `202` as done, `429`/`503` as retry-with-backoff, `422` as a payload
   defect to log and drop.
7. Never derive `action` from the response status — report the decision you
   actually made.

---

## 9. Verifying locally

```bash
curl -i -X POST http://127.0.0.1:3000/api/internal/events/ingest \
  -H "Authorization: Bearer $EVENT_INGEST_TOKEN" \
  -H "Content-Type: application/json" \
  --data @batch.json
```

Expected `202` with `{"accepted": <n>, "duplicates": 0}`. The row appears in
**Monitoring → Activity Logs** after the processor consumes the event
(typically within a second locally).

---

## 10. Gateway heartbeat (liveness)

Events prove that a gateway **was** working when the last event happened. They do
not prove it is working now, because a quiet website legitimately produces no
events. The heartbeat endpoint gives ShieldX a verified, low-cost liveness
signal so gateway health never has to be guessed from old rows.

```
POST {SHIELDX_API_BASE_URL}/api/internal/gateways/heartbeat
Authorization: Bearer <EVENT_INGEST_TOKEN>
Content-Type: application/json

{
  "organizationId": "8e8729db-160b-41f0-8abd-037e70d2f7ae",
  "gatewayId": "edge-fra-01",
  "gatewayVersion": "1.4.2",
  "sentAt": "2026-12-29T09:15:22.481+01:00"
}
```

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `organizationId` | UUID | yes | Organisation the gateway belongs to. Unknown ids are rejected with `422`. |
| `gatewayId` | string, 1–128 | yes | Same identifier used in event batches. |
| `gatewayVersion` | string, 1–64 | no | Diagnostic only; stored nowhere sensitive. |
| `sentAt` | ISO 8601 with offset | no | The gateway's own clock. **Ignored for health**; only the ShieldX receive time is trusted. |

**Accepted → `202`**

```json
{ "accepted": true, "receivedAt": "2026-12-29T08:15:23.004Z" }
```

Rules:

- Send a heartbeat every **30–60 seconds** while the gateway is running. That is
  well inside the default 5-minute healthy window.
- A heartbeat only needs the bearer token; no browser session or CSRF token.
- The server receive time is the signal. A gateway with a wrong clock cannot
  make itself look healthy or unhealthy.
- `401` means the token is wrong; `422` means the organisation id is unknown or a
  field is invalid. Both are configuration defects — log and fix, do not retry
  the same payload forever.
- Heartbeats are cheap: they upsert one row per organisation + gateway id.

### How health is derived

`lastSignalAt` is the newest of the last heartbeat and the last accepted ingest
batch. Historical events are never used.

| Condition | Status |
| --- | --- |
| No heartbeat and no accepted batch ever | `UNKNOWN` — not healthy, not offline |
| Signal within `GATEWAY_HEALTHY_WITHIN_SECONDS` (default 300) | `HEALTHY` |
| Signal older than healthy but within `GATEWAY_DELAYED_WITHIN_SECONDS` (default 3600) | `DELAYED` |
| Signal older than the delayed window | `OFFLINE` |

A gateway that only ever sent events (no heartbeat) can still be `HEALTHY` while
batches keep arriving, but it becomes `DELAYED`/`OFFLINE` when they stop. That is
the honest reading: if events stop, ShieldX has no proof the gateway is alive.
Deploying the heartbeat removes that ambiguity, especially for websites with
little traffic.

### Related settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `GATEWAY_HEALTHY_WITHIN_SECONDS` | `300` | Signal age that still counts as healthy. |
| `GATEWAY_DELAYED_WITHIN_SECONDS` | `3600` | Signal age that still counts as delayed. |
| `GATEWAY_TELEMETRY_STOP_WITHIN_SECONDS` | `86400` | How long a reachable gateway may legitimately send no events before *telemetry stopped* is raised. |
| `GATEWAY_FAILURE_WINDOW_SECONDS` | `3600` | How recent a rejected ingest must be to raise an ingestion-failure alert. |
| `GATEWAY_ALERT_SWEEP_ENABLED` | `true` | Turns the notification sweep on or off. |
| `GATEWAY_ALERT_SWEEP_SECONDS` | `300` | How often the sweep evaluates gateways. |
| `GATEWAY_ALERT_DEDUPE_SECONDS` | `21600` | Window in which the same alert is not raised twice. |

Verify a heartbeat locally:

```bash
curl -i -X POST http://127.0.0.1:3000/api/internal/gateways/heartbeat \
  -H "Authorization: Bearer $EVENT_INGEST_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"organizationId":"<org-uuid>","gatewayId":"edge-local-01"}'
```

The gateway then appears in **Monitor → Gateway Health** as `Healthy`, and the
same state shows on the website security page for every website it reports.
