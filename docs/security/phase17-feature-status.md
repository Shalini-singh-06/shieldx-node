# Phase 17 — Website Activity Logs (Feature Status)

Status: **implemented and verified end to end via the event collector**. Live
gateway traffic has not been run yet, and the gateway Go changes have not been
compiled on this machine.

Phase 1 of the client specification (full field mapping and the full Activity
Logs column set) is complete. Phase 2 (advanced search and investigation) is
implemented and verified in the local workspace. Phase 3 (gateway health and
telemetry monitoring) is implemented and verified in the local workspace.
Phase 4 (CSV export, configurable retention and activity reporting) is
implemented and verified in the local workspace. See
`phase17-phase1-completion-report.md`,
`phase17-phase2-completion-report.md`,
`phase3-gateway-health-completion-report.md` and
`phase17-phase4-completion-report.md` for the reports.

Screens: **Monitoring → Activity Logs** (`/activity-logs`), **Monitor → Gateway
Health** (`/gateway-health`), plus **Activity history** and **Gateway telemetry**
cards on the website security page.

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
| `incidentLinkedAt` | timestamp? | When ShieldX linked the row to an incident (null for rows linked before this was recorded) |
| `eventId` | varchar(64)? | Source event id, so the row can be traced back to its security event |
| `requestId` | varchar(128) | Source request id (empty if unknown) |
| `method` | varchar(16) | HTTP method (empty if unknown) |
| `path` | varchar(2048) | Request path, query string may be scrubbed by the source |
| `requestAt` | timestamp | When the request arrived |
| `occurredAt` | timestamp? | Gateway event time as reported by the source |
| `responseAt` | timestamp? | When the response completed (null if unmeasured) |
| `durationMs` | int? | Measured request duration |
| `statusCode` | int? | HTTP status (null if unavailable) |
| `sourceIp` | varchar(45)? | Source address as reported (null if unavailable) |
| `severity` | `EventSeverity`? | Severity the source assigned to the matched rule |
| `ruleId` | varchar(128)? | Rule that produced the decision, when reported |
| `action` | `ActivityAction` | `ALLOWED` / `BLOCKED` / `CHALLENGED` / `LOGGED` / `REPORTED` / `UNKNOWN` |
| `actionReason` | varchar(500)? | Source-reported reason for the action |
| `respondingService` | varchar(160)? | Service that produced the response |
| `dataSource` | varchar(64) | Reporting source, e.g. `gateway` |
| `metadata` | jsonb | Trace fields: `eventId`, `gatewayId`, `ruleId`, `category` |
| `createdAt` | timestamp | Insert time |

Indexes: `(organizationId, requestAt)`, `(organizationId, websiteId, requestAt)`,
`(organizationId, statusCode)`, `(organizationId, action)`,
`(organizationId, severity)`, `(organizationId, dataSource)`,
`(organizationId, requestId)`, `(organizationId, eventId)`.

`sourceIp`, `severity` and `ruleId` are promoted from the trace metadata into
real columns so the screen can show and filter them. `eventId`, `occurredAt` and
`incidentLinkedAt` are likewise real columns: `eventId` lets the detail panel
find the matching security event, `occurredAt` preserves the gateway's own event
time, and `incidentLinkedAt` records when ShieldX linked the row to an incident.
All of them stay `NULL` when they were not reported or recorded, and
`metadata.eventId` is still written for older consumers.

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
| `20261229100000_phase17_activity_log_details` | Adds `sourceIp`, `severity`, `ruleId`; adds `CHALLENGED` / `LOGGED` enum values; severity index |
| `20261229150000_phase2_activity_log_timeline` | Adds `eventId`, `occurredAt`, `incidentLinkedAt`; backfills them from the matching security event and the existing incident link |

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
| `CHALLENGED` | Challenged | Source reported a challenge was issued |
| `LOGGED` | Logged | Source reported it only observed the request |
| `REPORTED` | Reported | Legacy value for rows written before challenge/log were split |
| `UNKNOWN` | Unknown | Source did not report an action |

Mapping from the canonical event action
(`apps/event-processor/src/processor.ts`, `toActivityAction`):

| Source event action | Activity action |
| --- | --- |
| `allow` | `ALLOWED` |
| `block` | `BLOCKED` |
| `challenge` | `CHALLENGED` |
| `log` | `LOGGED` |
| anything else | `UNKNOWN` |

The status code is displayed separately and is never used to derive the action.
A `403` with `action: "log"` stays **Logged**; a `200` with `action: "block"`
stays **Blocked**.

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
  - `eventId` and `occurredAt` come from the source event.
  - `requestAt`: `responseAt - durationMs` when both a response time and a
    measured duration exist, otherwise `occurredAt`.
  - Unreported fields stay `null` / empty string.
  - `metadata` keeps `eventId`, `gatewayId`, `ruleId`, `category` for tracing.
- The activity row is written in the **same transaction** as the security event,
  so a stored event always has its activity row and a failed write rolls back
  both.
- `linkActivityLogs()` runs after incident correlation and sets `incidentId` and
  `incidentLinkedAt` on the activity rows whose `eventId` belongs to the
  incident, only when the row is not already linked.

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
| `action` | `ALLOWED`/`BLOCKED`/`CHALLENGED`/`LOGGED`/`REPORTED`/`UNKNOWN` | Reported action |
| `severity` | `INFO`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL` | Reported severity |
| `method` | string ≤16 | HTTP method, case-insensitive |
| `respondingService` | string ≤160 | Responding service, case-insensitive |
| `dataSource` | string ≤64 | e.g. `gateway` |
| `search` | string | Case-insensitive match on `requestId`, `eventId`, `path`, `sourceIp`, `ruleId`, `respondingService`, `dataSource`, website name and website domain |
| `range` | `today`/`24h`/`7d`/`30d`/`90d` | Server-side preset, resolved in the organization timezone |
| `from` | date | `requestAt >= from` (takes precedence over `range`) |
| `to` | date | `requestAt <= to` (takes precedence over `range`) |
| `limit` | int | Page size |
| `offset` | int | Page offset |

`range` presets: `today` starts at local midnight in the organization timezone
and ends now; the rolling windows are exact hour offsets from now (24h, 7d, 30d,
90d). Explicit `from`/`to` values override the preset so a custom range can be
combined with a preset name without surprising the caller.

Ordering: `requestAt DESC, id DESC` (stable pagination).

Response:

```json
{
  "total": 0,
  "limit": 25,
  "offset": 0,
  "items": [],
  "timezone": "Europe/Berlin",
  "dataSources": [],
  "methods": [],
  "respondingServices": []
}
```

- `timezone` comes from `Organization.timezone`, falling back to `UTC`. It is the
  timezone the UI formats timestamps in and the one presets resolve against.
- `dataSources`, `methods` and `respondingServices` list the distinct values that
  actually have rows in the organization, and feed the corresponding filters.

Each item includes the website summary (`id`, `name`, `domain`) and the related
incident summary (`id`, `incidentNumber`, `title`, `status`) when linked.

### `GET /:activityLogId` — detail

Returns one row scoped to the organization, with the same website/incident
summaries, plus a `securityEvent` summary looked up by `eventId` (falling back to
`metadata.eventId` for older rows): event id, occurred/received times, gateway
id, request fields, status, rule, category, severity, action and metadata. The
full activity `metadata` is returned unchanged. Non-UUID ids and rows from
another organization return **404**, not a leak of existence.

---

## 6. Frontend

### Route and navigation

- `/activity-logs` → `src/pages/activity/ActivityLogsPage.tsx`
- Registered in `src/App.tsx`; navigation entry in `src/lib/navigation.ts` under
  Monitoring.
- Query param `?websiteId=<id>` preselects the website filter (used by the
  website page deep link).

### Table

Columns: **Request time | Website (name + domain) | Request (method + path, request
ID) | Source IP | Status | Action | Action reason | Duration | Responded |
Responding service | Severity | Source**

- Timestamps are rendered in the organization timezone, 24-hour clock.
- Website shows the name with the domain underneath.
- Request shows `METHOD path` with the request ID underneath.
- Status badge tone is purely visual (5xx destructive, 4xx warning, 3xx info,
  2xx default) and does not imply an action.
- Action badge comes from `action` only.
- Duration shows `<n> ms` (or seconds above 1000 ms) from `durationMs`, else
  **Not available**.
- Severity badge comes from `severity`; missing values render **Not available**.
- Source is the reporting `dataSource` (`gateway`).
- A row is a button: click, Enter or Space opens the request detail drawer.

### Filters

- Date range: **Today**, **Last 24 hours**, **Last 7 days** (default), **Last 30
  days** — sent to the server as `range` and resolved in the organization
  timezone. The API also accepts `90d` and explicit `from`/`to`.
- Website: all websites, or one website.
- Severity: all, Critical, High, Medium, Low, Info.
- Status: all, or a common code list
  (200, 201, 204, 301, 302, 400, 401, 403, 404, 429, 500, 502, 503).
- Action: all, Allowed, Blocked, Challenged, Logged, Reported, Unknown.
- Method: all, or one of the methods returned by the API.
- Responding service: all, or one of the services returned by the API.
- Data source: all, or one of the sources returned by the API.
- Search: request ID, event ID, website name, domain, path, source IP, rule,
  service or source. Typing is debounced (300 ms) so a request is not sent per
  keystroke.
- Pagination: 25 rows per page with a range label and page controls.
- Any filter change resets to page 1; changing filters builds a new request key.
- *Reset filters* appears whenever any filter or the search differs from the
  default.

### Detail drawer

A right-side responsive drawer (`Sheet`) with four parts:

1. **Header** — request ID, action badge, severity badge, website and the
   gateway event time (falls back to the request time).
2. **Request timeline** — six steps:
   *Request observed* → *Security evaluation* → *Action reported* → *Response
   recorded* → *Event ingested into ShieldX* → *Incident linked*.
   Each step carries a `Gateway`, `ShieldX` or `Derived` badge, its own
   timestamp, a short note on where that time comes from, and a one-line
   description. A step with no stored time shows **Time not recorded**; times are
   never estimated or interpolated. The intro line explains that gateway
   timestamps come from the connected source while ShieldX timestamps record
   ingestion and linking inside ShieldX.
3. **Detail sections** — Request information (request ID, event ID, method, path,
   source IP, gateway event time, request time, website), Response information
   (status, response time, duration, responding service), Security decision
   (reported action, reason, rule, severity, data source), Event metadata
   (gateway id, category, rule, ingestion time, raw activity and security-event
   metadata), Related security event (looked up by `eventId`, with a link to
   Security Events), Related incident (link to the incident, or "link time not
   recorded" when the row was linked before that timestamp existed).
4. **Honesty note** in the Security decision section: an `UNKNOWN` action states
   that ShieldX does not infer blocked or allowed from the status code; any other
   action states that it comes from the connected source.

- Missing values render **Not available**.
- Timestamps include the timezone abbreviation.
- Loading shows a skeleton; a failed detail request shows an inline error with
  retry; the drawer stays open on the list row it was opened from.

### Empty and loading states

- Loading: skeleton blocks via `DataState`.
- No rows at all: **No activity recorded yet** — "No request/response activity
  has been stored for this organization in the selected range."
- Filters applied but nothing matched: **No activity matches these filters** with
  a *Reset filters* action.
- Error: `DataState` error panel with a retry action.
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
   `Authorization: Bearer $EVENT_INGEST_TOKEN` → **202**,
   `{accepted: 4, duplicates: 0}`.
2. Processor wrote one security event and one activity row per batch event.
3. Rows covered every outcome: `BLOCKED` / `CRITICAL` / `203.0.113.44` / rule
   `942100` / `42 ms`; `CHALLENGED` / `MEDIUM` / `429`; `LOGGED` / `LOW` / `200`;
   `ALLOWED` / `INFO` / `200`. Unreported reason and `respondingService` stayed
   `NULL` and rendered **Not available**.
4. Incident correlation linked the blocking event; the detail dialog showed
   `INC-000001`.
5. `GET /activity-logs` returned the rows with `timezone = Europe/Berlin`, and
   the screen rendered all twelve columns.
6. Test rows are still present in the local database from this verification; they
   can be removed to restore the neutral empty state.

Current state of the local table: **4 verification rows** from the batch above —
no seeded or demo data exists.

### Phase 2 verification

1. Migration applied to the local database; the failed first attempt was marked
   rolled back before re-running (the backfill join needed an explicit
   `eventId::text` cast).
2. API smoke test with the demo owner: `GET .../activity-logs?limit=3&range=30d`
   returned 4 rows with `eventId`, `occurredAt` and `incidentLinkedAt`, and
   `GET .../activity-logs/:id` returned the matching `securityEvent`.
3. Browser walkthrough at `/activity-logs`:
   - Search by request ID, event ID, source IP, website name and domain each
     narrowed the list to exactly one row.
   - Severity filter (Critical) narrowed to the blocked request.
   - Range preset **Today** returned the four same-day rows; the API also
     accepted the other presets.
   - No-match search showed the filtered empty state with *Reset filters*.
   - Row click opened the drawer: all six timeline steps rendered with the right
     `Gateway`/`ShieldX` badges, and the incident step showed **Time not
     recorded** because the pre-existing link has no stored link time.
   - Detail sections showed the related security event (gateway id, category,
     stored action, metadata) and the related incident link.
   - No console errors.

### Test coverage

- `apps/event-processor/test/processor-mapping.test.ts`: Phase 17 mapping tests
  (live row fields incl. source IP/severity/rule, no block inference from 403, no
  allow inference from 200, challenge vs log kept distinct, unreported fields stay
  empty, request time derived from response time and duration, reason fallback
  sources, `eventId` / `occurredAt` propagation).
- `apps/control-api/test/activity-range.spec.ts`: 11 tests for timezone range
  resolution (UTC, positive and negative offsets, DST on both sides of a
  transition, unknown timezone fallback, rolling windows).
- `apps/control-api/test/phase2.activity-logs.integration.spec.ts`: 9 tests for
  list/pagination, search by request ID / event ID / source IP / website name /
  domain, website/status/action/severity/method/service filters, range presets
  and explicit dates, invalid preset rejection (422 `VALIDATION_ERROR`), detail
  with related security event and incident, 404 isolation, tenant list isolation,
  and authentication/permission enforcement.
- Event processor suite: 24/24 passing.
- Activity range suite: 11/11 passing.
- Phase 2 activity log suite: 9/9 passing.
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
3. **External gateway package not in the backend repo.** The gateway and AI
   service are outside the repository scope; the collector contract is documented
   in `shieldx-node/docs/integrations/external-gateway-telemetry.md`.
4. **Demo DB is local.** The dev database lives outside the repo and currently
   holds the four verification rows described in §8.

---

## 10. File map

| Area | Path |
| --- | --- |
| Schema | `packages/database/prisma/schema.prisma` (`ActivityLog`, `ActivityAction`) |
| Migrations | `20261225120000_phase17_activity_logs`, `20261225130000_phase17_activity_log_action_reason`, `20261228120000_phase17_drop_simulated`, `20261229100000_phase17_activity_log_details`, `20261229150000_phase2_activity_log_timeline` |
| API | `apps/control-api/src/activity-logs/` (`controller`, `service`, `activity-range`, `dto`) |
| API tests | `apps/control-api/test/activity-range.spec.ts`, `apps/control-api/test/phase2.activity-logs.integration.spec.ts` |
| Event contract | `packages/security-contracts/src/index.ts` |
| Gateway event shape | `apps/gateway/internal/events/events.go` |
| Gateway publishing | `apps/gateway/internal/server/server.go` |
| Processor | `apps/event-processor/src/processor.ts` |
| Processor tests | `apps/event-processor/test/processor-mapping.test.ts` |
| Frontend page | `shieldx-front/src/pages/activity/ActivityLogsPage.tsx` |
| Frontend client | `shieldx-front/src/services/api/activity.ts` |
| Website card | `shieldx-front/src/pages/websites/WebsiteSecurityPage.tsx` |
| Routing/navigation | `shieldx-front/src/App.tsx`, `shieldx-front/src/lib/navigation.ts` |

---

## 11. Phase 3 — Gateway health and telemetry

Status: **implemented and verified in the local workspace**.

### What it does

- Adds a `Gateway` table (unique per organization + gateway ID) storing the last
  heartbeat, last accepted ingest, event facts, batch details, failures and the
  website IDs the gateway reported.
- Derives status only from `lastSignalAt = max(lastHeartbeatAt, lastIngestAt)`:
  no signal → `UNKNOWN`, within the healthy window → `HEALTHY`, within the
  delayed window → `DELAYED`, beyond → `OFFLINE`.
- Adds `POST /api/internal/gateways/heartbeat` (ingest bearer token) so a gateway
  can prove liveness without producing events. Server receive time is the signal;
  `sentAt` is ignored for health.
- Adds `GET /organizations/:orgId/gateways`, `GET /organizations/:orgId/gateways/:gatewayId`
  (`security_event:read`) and `GET /organizations/:orgId/websites/:websiteId/telemetry`
  (`website:read`).
- Raises notifications for offline gateways, stopped telemetry, ingestion
  failures and delayed processing. Unknown gateways never alert, and a quiet
  website is not treated as broken.
- Downgrades website protection when its reporting gateway is offline; an
  `UNKNOWN` gateway does not erase a stored traffic verification but is never
  treated as proof of protection.
- Adds **Monitor → Gateway Health** and a **Gateway telemetry** card on the
  website security page.

### Settings

`GATEWAY_HEALTHY_WITHIN_SECONDS` (300), `GATEWAY_DELAYED_WITHIN_SECONDS` (3600),
`GATEWAY_TELEMETRY_STOP_WITHIN_SECONDS` (86400),
`GATEWAY_FAILURE_WINDOW_SECONDS` (3600), `GATEWAY_ALERT_SWEEP_ENABLED` (true),
`GATEWAY_ALERT_SWEEP_SECONDS` (300), `GATEWAY_ALERT_DEDUPE_SECONDS` (21600).

### Migrations

`20261229170000_phase3_gateway_health`,
`20261229171000_phase3_gateway_websites`. Both additive and backfilled; backfilled
gateways have no stored signal and are therefore `UNKNOWN` until they report.

### Tests

- `apps/control-api/src/gateway-health/phase3.gateway-health.spec.ts`: 10 unit
  tests (status boundaries, no-signal → unknown, alert suppression, freshness,
  website aggregation, threshold clamping).
- `apps/control-api/test/phase3.gateway-health.integration.spec.ts`: 13
  integration tests (heartbeat auth, healthy, unknown before events, ingest
  association, duplicate batch, rejected batch alert, tenant isolation, offline,
  delayed, backfilled unknown, filters without changing summary, notification
  dedupe, protection downgrade).
- `shieldx-front/src/test/gateway-health.test.ts`: 5 tests for the presentation
  helpers (Unknown is never healthy, status tones, missing signal wording,
  elapsed ages, attention counts).

### Known gaps

1. Gateway Go heartbeat sending is documented but not compiled here (no Go
   toolchain).
2. No live gateway traffic yet; verification used real collector ingests and real
   heartbeat calls.
3. Backfilled gateways stay `UNKNOWN` by design until they heartbeat or ingest
   again.
4. Local verification gateways and alerts exist only in the local development
   database.

### File map

| Area | Path |
| --- | --- |
| Schema | `packages/database/prisma/schema.prisma` (`Gateway`) |
| Migrations | `20261229170000_phase3_gateway_health`, `20261229171000_phase3_gateway_websites` |
| Rules | `apps/control-api/src/gateway-health/gateway-health.ts` |
| Service | `apps/control-api/src/gateway-health/gateway-telemetry.service.ts` |
| API | `apps/control-api/src/gateway-health/gateway-health.controller.ts` |
| Alerts | `apps/control-api/src/gateway-health/gateway-alert.scheduler.ts` |
| Ingest hooks | `apps/control-api/src/events/ingest/event-collector.service.ts` |
| Website telemetry | `apps/control-api/src/security/security.service.ts` |
| Tests | `apps/control-api/src/gateway-health/phase3.gateway-health.spec.ts`, `apps/control-api/test/phase3.gateway-health.integration.spec.ts` |
| Frontend page | `shieldx-front/src/pages/gateways/GatewayHealthPage.tsx` |
| Frontend client | `shieldx-front/src/services/api/gateways.ts` |
| Frontend helpers | `shieldx-front/src/lib/gatewayHealth.ts` |
| Website card | `shieldx-front/src/pages/websites/WebsiteSecurityPage.tsx` |
| Routing/navigation | `shieldx-front/src/App.tsx`, `shieldx-front/src/lib/navigation.ts` |
| Contract doc | `docs/integrations/external-gateway-telemetry.md` §10 |

---

## 12. Phase 4 — Enterprise export, retention and reporting

### What it does

- **CSV export** (`GET .../activity-logs/export`) writes the rows the list is
  currently showing, with the same filters, as a UTF-8/CRLF file with exactly
  fifteen columns: Timestamp, Website, Request ID, Event ID, Source IP, HTTP
  method, Path, Status code, Action, Action reason, Response timestamp,
  Duration, Responding service, Severity, Data source. Timestamps are ISO 8601
  UTC; unreported values are empty. Values that begin with `=`, `+`, `-`, `@`,
  a tab or a carriage return are prefixed with an apostrophe so a spreadsheet
  cannot execute them. Exports are capped at `ACTIVITY_EXPORT_MAX_ROWS` (default
  50,000) and report `X-Export-Row-Count`, `X-Export-Total`,
  `X-Export-Truncated` and `X-Export-Max-Rows`. Every export writes an
  `activity_logs.exported` audit row.
- **Activity summary** (`GET .../activity-logs/summary`) counts stored rows:
  total, allowed, blocked, challenged, logged-only, high severity (High and
  Critical) and a separate critical count, plus a website-wise table and data
  freshness. Gateway telemetry is reused from the Gateway Health service.
- **Retention** (`GET`/`PATCH .../activity-logs/retention`) reads and updates
  `Organization.dataRetentionDays` (default 90, clamped 7–3,650). The card shows
  the cutoff, stored count, eligible count, incident-linked preserved count,
  oldest/newest record, last cleanup and sweep state. Reading requires
  `security_event:read`; changing requires `organization:update`.
- **Scheduled cleanup** runs every `ACTIVITY_LOG_RETENTION_SWEEP_SECONDS`
  (default 21,600; minimum 300), per organization, in batches of
  `ACTIVITY_LOG_RETENTION_BATCH_SIZE` (default 5,000). It deletes only rows
  older than the effective cutoff **and** with `incidentId IS NULL`. The
  effective window is `max(organization window, ACTIVITY_LOG_RETENTION_MIN_DAYS
  (default 7))`. Non-empty deletions write `activity_logs.retention_purged`.
  Set `ACTIVITY_LOG_RETENTION_ENABLED=false` to disable.
- **Dedup TTL is separate.** `EVENT_DEDUP_TTL_SECONDS` only controls batch
  deduplication in the event processor and never deletes stored activity rows.
  The UI says this explicitly.

### APIs

| Method | Route | Permission |
| --- | --- | --- |
| GET | `/organizations/:orgId/activity-logs/export` | `security_event:read` |
| GET | `/organizations/:orgId/activity-logs/summary` | `security_event:read` |
| GET | `/organizations/:orgId/activity-logs/retention` | `security_event:read` |
| PATCH | `/organizations/:orgId/activity-logs/retention` | `organization:update` |

Static routes are declared before `:activityLogId`. The export headers are in
the CORS exposed-header list.

### Settings

`ACTIVITY_EXPORT_MAX_ROWS` (50,000), `ACTIVITY_LOG_RETENTION_ENABLED` (true),
`ACTIVITY_LOG_RETENTION_SWEEP_SECONDS` (21,600; min 300),
`ACTIVITY_LOG_RETENTION_BATCH_SIZE` (5,000),
`ACTIVITY_LOG_RETENTION_MIN_DAYS` (7).

### Migrations

None. Retention reuses `Organization.dataRetentionDays`; no table or column was
added.

### Tests

- `apps/control-api/test/phase4.activity-log-export.spec.ts`: 14 unit tests
  (column order, UTC formatting, empty cells, formula guard, quoting, BOM/CRLF,
  clamping, cutoff).
- `apps/control-api/test/phase4.activity-logs-enterprise.integration.spec.ts`:
  15 integration tests (export filters and scope, audit, truncation, summary
  counts, website breakdown, freshness, retention read/update, validation,
  purge preservation, sweep batching, tenant isolation, authorization).
- Frontend suite: 5 files / 14 tests pass; type checks pass.

End-to-end in the local workspace: four real collector ingests; activity rows
consistent with their security events on organization + event ID; CSV verified
header by header, including a status-200 row with action `Logged`; retention
changed to 30 days and restored to 90 with audit rows; analyst/viewer gating
verified; a role without `security_event:read` saw the access-denied view with
no data; empty and API-down error states verified with retry recovery.

### Known gaps

1. Export is synchronous and capped at 50,000 rows; no background export job.
2. Retention is organization-wide; no per-website override or archive step.
3. Incident-linked rows are never deleted, by design.
4. Cleanup is schedule-only; there is no manual purge action.
5. Gateway Go source is outside the versioned repository and no Go toolchain is
   available, so gateway-side changes are uncompiled. Phase 4 made no gateway
   changes.
6. No live gateway traffic yet; verification used real collector ingests.
7. Eleven pre-existing failures remain in the full control-api suite (8 Phase 3
   auth/MFA isolation, 2 Phase 7 WAF snapshot, 1 Phase 17 onboarding), all in
   other modules; every Activity Logs test passes.

### File map

| Area | Path |
| --- | --- |
| Filters | `apps/control-api/src/activity-logs/activity-log.filters.ts` |
| CSV | `apps/control-api/src/activity-logs/activity-log.csv.ts` |
| Retention rules | `apps/control-api/src/activity-logs/activity-log.retention.ts` |
| Sweep | `apps/control-api/src/activity-logs/activity-log-retention.scheduler.ts` |
| Service | `apps/control-api/src/activity-logs/activity-logs.service.ts` |
| API | `apps/control-api/src/activity-logs/activity-logs.controller.ts` |
| Settings | `packages/shared-types/src/env.ts` |
| Tests | `apps/control-api/test/phase4.activity-log-export.spec.ts`, `apps/control-api/test/phase4.activity-logs-enterprise.integration.spec.ts` |
| Frontend page | `shieldx-front/src/pages/activity/ActivityLogsPage.tsx` |
| Frontend client | `shieldx-front/src/services/api/activity.ts` |
