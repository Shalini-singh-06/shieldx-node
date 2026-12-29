# Phase 17 — Website Activity Logs (Feature Status)

Status: **implemented and verified end to end via the event collector**. Live
gateway traffic has not been run yet, and the gateway Go changes have not been
compiled on this machine.

Screen: **Monitoring → Activity Logs** (`/activity-logs`), plus an **Activity
history** card on the website security page.

---

## 1. What the feature does

Activity Logs is a tenant-scoped request/response history for the organization's
websites. Every row is one request/response pair **as reported by a connected
activity source** (currently the ShieldX gateway).

The guiding rule is honesty about provenance:

- The reported action is whatever the source said. ShieldX never turns a `403`
  into "blocked" on its own.
- Anything the source did not report is stored as `NULL` and displayed as
  **Not available**; nothing is filled in with plausible-looking values.
- The feature stores no request/response bodies, cookies, credentials or payment
  data. Only short, source-provided reasons are kept.

---

## 2. Data model

Table: `activity_logs` (Prisma model `ActivityLog`).

| Column | Type | Notes |
| --- | --- | --- |
| `id` | UUID | Primary key |
| `organizationId` | UUID | Tenant scope, `ON DELETE CASCADE` |
| `websiteId` | UUID? | `ON DELETE SET NULL` if the website is removed |
| `incidentId` | UUID? | Set when the event is correlated into an incident |
| `requestId` | varchar(128) | Source request id (empty if unknown) |
| `method` | varchar(16) | HTTP method (empty if unknown) |
| `path` | varchar(2048) | Request path, query string may be scrubbed by the source |
| `requestAt` | timestamp | When the request arrived |
| `responseAt` | timestamp? | When the response completed (null if unmeasured) |
| `durationMs` | int? | Measured request duration |
| `statusCode` | int? | HTTP status (null if unavailable) |
| `action` | `ActivityAction` | `ALLOWED` / `BLOCKED` / `REPORTED` / `UNKNOWN` |
| `actionReason` | varchar(500)? | Source-reported reason for the action |
| `respondingService` | varchar(160)? | Service that produced the response |
| `dataSource` | varchar(64) | Reporting source, e.g. `gateway` |
| `metadata` | jsonb | Trace fields: `eventId`, `gatewayId`, `ruleId`, `category` |
| `createdAt` | timestamp | Insert time |

Indexes: `(organizationId, requestAt)`, `(organizationId, websiteId, requestAt)`,
`(organizationId, statusCode)`, `(organizationId, action)`,
`(organizationId, dataSource)`, `(organizationId, requestId)`.

Row Level Security is enabled and forced with policy
`activity_logs_tenant_isolation`, comparing `organizationId` against
`current_setting('app.current_organization')`. The API also opens every query
through the tenant-scoped context helper.

### Migrations

| Migration | What it did |
| --- | --- |
| `20261225120000_phase17_activity_logs` | Enum, table, indexes, FKs, RLS |
| `20261225130000_phase17_activity_log_action_reason` | Adds `actionReason` |
| `20261228120000_phase17_drop_simulated` | Drops the demonstration-data marker |

The `simulated` column existed only to label seeded demo rows. All demo data and
the seeding script were removed, so the column was dropped. Only real,
source-reported rows are stored now.

---

## 3. Action semantics

`ActivityAction` is the only source of the "Reported action" column:

| Stored value | UI label | Meaning |
| --- | --- | --- |
| `ALLOWED` | Allowed | Source reported the request was allowed |
| `BLOCKED` | Blocked | Source reported it was blocked |
| `REPORTED` | Reported | Source logged/challenged the request without deciding to allow or block |
| `UNKNOWN` | Unknown | Source did not report an action |

Mapping from the canonical event action
(`apps/event-processor/src/processor.ts`, `toActivityAction`):

| Source event action | Activity action |
| --- | --- |
| `allow` | `ALLOWED` |
| `block` | `BLOCKED` |
| `challenge` | `REPORTED` |
| `log` | `REPORTED` |
| anything else | `UNKNOWN` |

The status code is displayed separately and is never used to derive the action.
A `403` with `action: "log"` stays **Reported**.

### Action reason

`sourceReportedReason()` takes the first non-empty string from:

1. the event's explicit `actionReason`
2. `metadata.reason`
3. `metadata.rule_name`

It is trimmed to 500 characters and returned as `null` when the source reported
nothing. It is never synthesized from the status code or the action.

---

## 4. Ingestion pipeline (end to end)

```
website request
   │
   ▼
ShieldX gateway  ──  builds a v2 security event
   │                 (action, statusCode, actionReason, responseAt,
   │                  durationMs, respondingService, metadata)
   ▼
event collector  ──  POST /api/internal/events/ingest
   │                 (bearer EVENT_INGEST_TOKEN, batch validated by Zod)
   ▼
Redis stream  ──  shieldx:security-events:stream
   │
   ▼
event processor  ──  one transaction per event:
   │                 1. security_events row
   │                 2. activity_logs row (dataSource='gateway')
   │                 3. incident correlation + incident_events link
   │                 4. activity_logs.incidentId backfill
   ▼
PostgreSQL
```

### Gateway side (`apps/gateway`)

- `internal/events/events.go`: the `Event` struct carries `actionReason`,
  `responseAt`, `durationMs` and `respondingService` as optional JSON fields.
- `internal/server/server.go`:
  - `withLogging` stores the request start time in the request context.
  - `requestDurationMs` reads it and reports a measured duration.
  - `sourceActionReason(metadata)` copies only `reason` / `rule_name` already
    reported by the deciding layer, truncated to 500 characters.
  - `respondingService(action)` attributes gateway-generated
    block/challenge/rate-limit responses to `shieldx-gateway`; proxied origin
    responses are left unattributed because the gateway does not know the
    origin's service name.
  - `publishEvent` fills all four fields on every publish.

### Contract (`packages/security-contracts`)

The v2 event schema gained four optional fields:

| Field | Validation |
| --- | --- |
| `actionReason` | trimmed string, 1–500 chars |
| `responseAt` | ISO datetime with offset |
| `durationMs` | integer 0–600000 |
| `respondingService` | trimmed string, 1–160 chars |

They are optional so an older gateway cannot invalidate a batch, and bounded so
a bad producer cannot store unbounded text.

### Processor side (`apps/event-processor/src/processor.ts`)

- `toActivityLogCreateInput(event, websiteId)` builds the row.
  - `dataSource: 'gateway'`.
  - `requestAt`: `responseAt - durationMs` when both a response time and a
    measured duration exist, otherwise `occurredAt`.
  - Unreported fields stay `null` / empty string.
  - `metadata` keeps `eventId`, `gatewayId`, `ruleId`, `category` for tracing.
- The activity row is written in the **same transaction** as the security event,
  so a stored event always has its activity row and a failed write rolls back
  both.
- `linkActivityLogs()` runs after incident correlation and sets `incidentId` on
  the activity rows whose `metadata.eventId` belongs to the incident, only when
  the row is not already linked.

---

## 5. API

Base path: `/api/organizations/:organizationId/activity-logs`

Guard: `OrganizationContextGuard` + `PermissionsGuard`, permission
**`security_event:read`** (reused; no new permission or role change).

### `GET /` — list

Query parameters (Zod validated):

| Param | Type | Notes |
| --- | --- | --- |
| `websiteId` | UUID | Restrict to one website |
| `status` | int 100–599 | Exact status code |
| `action` | `ALLOWED`/`BLOCKED`/`REPORTED`/`UNKNOWN` | Reported action |
| `dataSource` | string ≤64 | e.g. `gateway` |
| `search` | string | Case-insensitive match on `requestId`, `path`, `respondingService`, `dataSource` |
| `from` | date | `requestAt >= from` |
| `to` | date | `requestAt <= to` |
| `limit` | int | Page size |
| `offset` | int | Page offset |

Ordering: `requestAt DESC, id DESC` (stable pagination).

Response:

```json
{
  "total": 0,
  "limit": 25,
  "offset": 0,
  "items": [],
  "timezone": "Europe/Berlin",
  "dataSources": []
}
```

- `timezone` comes from `Organization.timezone`, falling back to `UTC`. It is the
  timezone the UI formats timestamps in.
- `dataSources` lists the distinct sources that actually have rows, and feeds the
  "All sources" filter.

Each item includes the website summary (`id`, `name`, `domain`) and the related
incident summary (`id`, `incidentNumber`, `title`, `status`) when linked.

### `GET /:activityLogId` — detail

Returns one row scoped to the organization, with the same website/incident
summaries. Non-UUID ids and rows from another organization return **404**, not a
leak of existence.

---

## 6. Frontend

### Route and navigation

- `/activity-logs` → `src/pages/activity/ActivityLogsPage.tsx`
- Registered in `src/App.tsx`; navigation entry in `src/lib/navigation.ts` under
  Monitoring.
- Query param `?websiteId=<id>` preselects the website filter (used by the
  website page deep link).

### Table

Columns: **Timestamp | Website | Response status | Response time | Reported action**

- Timestamp is rendered in the organization timezone, 24-hour clock.
- Status badge tone is purely visual (5xx destructive, 4xx warning, 3xx info,
  2xx default) and does not imply an action.
- Response time shows `— ms` from `durationMs`, else **Not available**.
- Action badge comes from `action` only.
- Row click opens the detail dialog.

### Filters

- Date range: `24h`, `7d` (default), `30d`, `90d` — converted to `from`/`to`.
- Website: all websites, or one website.
- Status: all, or a common code list
  (200, 201, 204, 301, 302, 400, 401, 403, 404, 429, 500, 502, 503).
- Action: all, Allowed, Blocked, Reported, Unknown.
- Data source: all, or one of the sources returned by the API.
- Search: request ID, path, service or source.
- Pagination: 25 rows per page with a range label and page controls.
- Any filter change resets to page 1; changing filters builds a new request key.

### Detail dialog

Rows: Request ID, Website, Request timestamp, Response timestamp, Response
duration, Response status code, Responding service, Reported action, Data source,
plus full-width **Action reason** and **Related incident**.

- Missing values render **Not available**.
- Timestamps include the timezone abbreviation.
- A linked incident is a link to the incident detail page.
- Footer note: for `UNKNOWN`, "The source did not report an action… ShieldX does
  not infer blocked or allowed from the status code." Otherwise: "the reported
  action comes from the connected source".

### Empty and loading states

- Loading: skeleton blocks via `DataState`.
- No rows at all: **No activity recorded yet** — "No request/response activity
  has been stored for this organization in the selected range."
- Filters applied but nothing matched: **No activity matches these filters** with
  a *Reset filters* action.
- Footer: "Times shown in <timezone> · Actions are reported by the connected
  source and never inferred from the status code."

### Website security page

`src/pages/websites/WebsiteSecurityPage.tsx` has an **Activity history** card:
recent activity rows for that website, with **View all activity** linking to
`/activity-logs?websiteId=<id>`. When there are no rows it shows **No activity
recorded yet**.

### Client (`src/services/api/activity.ts`)

`fetchActivityLogs()` serializes the filters into a query string;
`fetchActivityLog()` loads one row. Types mirror the API exactly; there is no
client-side `simulated` or `sourceConnected` field any more.

---

## 7. Privacy and data-handling rules

- Persisted fields are limited to the ones in §2. No bodies, headers, cookies,
  authorization values, credentials or payment data.
- Free-form `metadata` is the source's trace metadata only (`eventId`,
  `gatewayId`, `ruleId`, `category`), not the request payload.
- `actionReason` is capped at 500 characters.
- The UI never fabricates a reason or action; it shows "Not available".
- Tenant isolation is enforced twice: RLS in the database and scoped access in
  the service.

---

## 8. Local development and verification

### Services

| Component | Local port |
| --- | --- |
| PostgreSQL | `127.0.0.1:55432`, database `shieldx_test` |
| Redis | `127.0.0.1:6379` |
| Control API | `127.0.0.1:3000` |
| Frontend (Vite) | `127.0.0.1:5173` |
| Event processor | `127.0.0.1:3001` |

### Commands used

```bash
# migrations
npx prisma migrate deploy --schema packages/database/prisma/schema.prisma
npm run build -w @shieldx/database

# backend
npm run build -w @shieldx/control-api
npm run start:prod -w @shieldx/control-api

# processor
npm run build -w @shieldx/event-processor
npm run start -w @shieldx/event-processor

# frontend
npm run dev -- --host 127.0.0.1 --port 5173   # VITE_API_BASE_URL=http://127.0.0.1:3000

# tests
npm test -w @shieldx/event-processor
npm test -w @shieldx/security-contracts
```

### Verified end-to-end flow

1. `POST /api/internal/events/ingest` with
   `Authorization: Bearer $EVENT_INGEST_TOKEN` → **202**, `{accepted: 1}`.
2. Processor wrote the security event and the activity row.
3. Row content: `BLOCKED`, reason "SQL injection pattern matched CRS rule
   942100", status `403`, duration `37–42 ms`, `respondingService =
   shieldx-gateway`, `dataSource = gateway`.
4. Incident was created from correlation and `activity_logs.incidentId` was set;
   API detail showed `INC-000001`.
5. `GET /activity-logs` returned the row with `timezone = Europe/Berlin`.
6. Test rows, incident, notification and counter were removed afterwards; the
   table was left empty.

Current state of the local table: **0 rows** — no demo data exists, so the screen
shows the neutral empty state until a real source reports activity.

### Test coverage

- `apps/event-processor/test/processor-mapping.test.ts`: 5 Phase 17 mapping tests
  (live row fields, no block inference from 403, unreported fields stay empty,
  request time derived from response time and duration, reason fallback sources).
- Event processor suite: 23/23 passing.
- Security contracts suite: 11/11 passing.
- Typecheck/build clean for `security-contracts`, `event-processor`,
  `control-api`, and `shieldx-front`.

---

## 9. Known gaps

1. **Gateway not compiled here.** No Go toolchain on this machine, so
   `apps/gateway` changes are written but unverified. Run `go build ./...` and
   `go test ./...` in `apps/gateway` on a machine with Go.
2. **No live gateway traffic yet.** End-to-end proof went through the collector
   endpoint, which exercises the same contract and processor path. Real gateway
   traffic should be run to confirm the field population in production-like
   conditions.
3. **Changes not committed.** `shieldx-front` still has uncommitted activity
   changes; the top-level repo is not a git repository.
4. **Demo DB is local.** The dev database lives outside the repo and was rebuilt
   after a machine restart; it holds no activity rows.

---

## 10. File map

| Area | Path |
| --- | --- |
| Schema | `packages/database/prisma/schema.prisma` (`ActivityLog`, `ActivityAction`) |
| Migrations | `packages/database/prisma/migrations/20261225120000_phase17_activity_logs`, `…_action_reason`, `20261228120000_phase17_drop_simulated` |
| API | `apps/control-api/src/activity-logs/` (`controller`, `service`, `dto`) |
| Event contract | `packages/security-contracts/src/index.ts` |
| Gateway event shape | `apps/gateway/internal/events/events.go` |
| Gateway publishing | `apps/gateway/internal/server/server.go` |
| Processor | `apps/event-processor/src/processor.ts` |
| Processor tests | `apps/event-processor/test/processor-mapping.test.ts` |
| Frontend page | `shieldx-front/src/pages/activity/ActivityLogsPage.tsx` |
| Frontend client | `shieldx-front/src/services/api/activity.ts` |
| Website card | `shieldx-front/src/pages/websites/WebsiteSecurityPage.tsx` |
| Routing/navigation | `shieldx-front/src/App.tsx`, `shieldx-front/src/lib/navigation.ts` |
