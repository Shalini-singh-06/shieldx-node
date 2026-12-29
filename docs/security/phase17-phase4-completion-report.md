# Phase 4 — Activity Logs: Enterprise Export, Retention & Reporting Report

Date: 29 December 2026
Scope: ShieldX Website Activity Logs, fed by real gateway telemetry
Status: **Phase 4 complete in the local workspace. Verification used real
collector ingests; live gateway traffic has not been run.**

---

## 1. Features completed

### 1.1 CSV export

- **Export CSV** on the Activity Logs screen downloads the rows the list is
  currently showing, with the same website, range, severity, status, action,
  method, service, source and search filters applied. Nothing is recomputed on
  the client.
- The file has exactly the fifteen agreed columns, in this order: Timestamp,
  Website, Request ID, Event ID, Source IP, HTTP method, Path, Status code,
  Action, Action reason, Response timestamp, Duration, Responding service,
  Severity, Data source.
- Timestamps are ISO 8601 UTC. Values the source did not report are left empty;
  ShieldX does not fill gaps with a guess.
- Action and severity are exported from the stored fields. A `200` response is
  never turned into "Allowed" and a `403` is never turned into "Blocked".
- The file is UTF-8 with a byte-order mark and CRLF line endings, so it opens
  correctly in Excel and in plain spreadsheet tools.
- Cells that begin with `=`, `+`, `-`, `@`, a tab or a carriage return are
  prefixed with an apostrophe, so opening the file cannot execute a formula
  supplied by a request field.
- The export is capped at `ACTIVITY_EXPORT_MAX_ROWS` (default 50,000). The
  response reports `X-Export-Row-Count`, `X-Export-Total`, `X-Export-Truncated`
  and `X-Export-Max-Rows`, and the screen warns when a file was truncated.
- Every export writes an `activity_logs.exported` audit entry with the applied
  filters, row count, total and truncation flag. The file itself is not stored.
- Export requires `security_event:read`. Tenant scope comes from the
  organization context, not from a request parameter.

### 1.2 Configurable retention and scheduled cleanup

- The **Log retention** card shows the current window, the cleanup cutoff, the
  number of stored records, how many are eligible for the next cleanup, how many
  are preserved because they are incident-linked, the oldest and newest record,
  the last cleanup result and whether automatic cleanup is enabled.
- Authorized members can change the window in a dialog. The value must be a
  whole number between 7 and 3,650 days; the server clamps the same range, so a
  direct API call cannot go outside it.
- Retention is stored on the existing `Organization.dataRetentionDays` field
  (default 90). There is no new table and no new column.
- A scheduled sweep runs every
  `ACTIVITY_LOG_RETENTION_SWEEP_SECONDS` (default 21,600 seconds, six hours;
  minimum 300 seconds) and can be disabled with
  `ACTIVITY_LOG_RETENTION_ENABLED=false`.
- The sweep processes one organization at a time inside that tenant's database
  context, in batches of `ACTIVITY_LOG_RETENTION_BATCH_SIZE` (default 5,000).
- Only rows older than the effective cutoff **and** with no incident link are
  deleted. Incident-linked rows are always preserved as evidence, even when they
  are older than the window.
- The effective window is the longer of the organization setting and the central
  safety floor `ACTIVITY_LOG_RETENTION_MIN_DAYS` (default 7). The floor exists so
  a deployment can stop aggressive deletion centrally.
- Deletions are audited as `activity_logs.retention_purged` with the deleted
  count, effective window and cutoff. The sweep runs without a user session, so
  the audit actor is empty by design.
- The UI states plainly that this window is **not** the event deduplication TTL.
  `EVENT_DEDUP_TTL_SECONDS` only controls how long the event processor remembers
  a batch id; it never deletes stored activity rows.

### 1.3 Activity reporting

The summary panel is calculated from stored activity rows, with the same filters
as the list:

- total requests observed, allowed, blocked, challenged and logged-only;
- high-severity requests (High and Critical) plus a separate Critical count in
  the API response;
- a website-wise table with requests, allowed, blocked, challenged, logged and
  high-severity counts per website;
- data freshness: oldest and latest request time, latest ingestion time and
  seconds since the latest request;
- gateway-wise telemetry, reused from the verified Gateway Health service rather
  than recomputed: gateway status, reason, last signal, last event, received
  event count, websites and freshness.

All figures are counts of stored records. Empty filters produce zeroes, not
estimates. When a request has no website, it is grouped as unassigned instead of
being dropped.

### 1.4 Permissions and access

- Reading the list, summary, retention card and export requires
  `security_event:read`.
- Changing retention requires `organization:update`. A member who can read but
  not update sees the card without the configure action.
- The page itself is guarded by the same read permission, so a role without it
  sees the standard "You do not have access to this view" state and no data.

### 1.5 Screen states

- Loading skeletons for the summary, list and retention card.
- A filtered empty state ("No activity matches these filters") with reset
  actions, distinct from the no-records-yet state.
- An inline error with **Retry** when the control API is unreachable; the
  retention card has its own retry.
- Export progress, success and failure feedback, including the truncation
  warning.
- Retention validation feedback and a confirmation toast after a successful
  change.

## 2. Features partially completed

| Item | What is done | What is not |
| --- | --- | --- |
| Gateway-side field population | The collector contract already accepts every field the export and report need | The gateway Go source is outside the versioned repository and there is no Go toolchain on this machine, so gateway changes remain uncompiled and unverified here. Phase 4 itself made no gateway changes. |
| Live traffic verification | Real collector ingests exercise the same validation, persistence and reporting path | No production or live gateway traffic has been run, so field population in the field is still unconfirmed |
| Large exports | Export is capped at 50,000 rows and reports truncation honestly | There is no asynchronous/background export, download link or email delivery for larger result sets |
| Retention scope | One organization-wide window, scheduled cleanup, incident-linked rows preserved | No per-website retention policy, no archive-before-delete, and no manual "purge now" action (deliberate: cleanup is schedule-only) |
| Reporting delivery | On-screen summary, website table and gateway telemetry, plus CSV export | No scheduled report email or PDF delivery; reporting is on demand |
| Gateway-wise metrics | Gateways with stored signals show status, last signal/event and received count | A gateway that has never reported shows Unknown with no event count rather than invented telemetry |

## 3. APIs and database changes

### 3.1 APIs

All routes are under `organizations/:orgId/activity-logs` and are tenant-scoped
by the organization context guard. Static routes are declared before
`:activityLogId`.

| Method | Route | Permission | Purpose |
| --- | --- | --- | --- |
| GET | `/export` | `security_event:read` | CSV download for the current filters, capped and audited |
| GET | `/summary` | `security_event:read` | Counts, website activity, freshness and gateway telemetry |
| GET | `/retention` | `security_event:read` | Current window, cutoff, impact and sweep settings |
| PATCH | `/retention` | `organization:update` | Change the organization retention window (7–3,650 days) |
| GET | `/` | `security_event:read` | Unchanged list endpoint; filters now shared with export and summary |
| GET | `/:activityLogId` | `security_event:read` | Unchanged detail endpoint |

The export response also exposes `X-Export-Row-Count`, `X-Export-Total`,
`X-Export-Truncated` and `X-Export-Max-Rows`; those headers were added to the
CORS exposed-header list so the browser client can read them.

Audit actions written by this phase:

- `activity_logs.exported` — filters, row count, total, truncation, row cap;
- `activity_logs.retention_updated` — previous and new window;
- `activity_logs.retention_purged` — deleted count, effective window, cutoff
  (system actor).

### 3.2 Database

No migration and no new table. Retention reuses
`Organization.dataRetentionDays` (integer, default 90). The purge query uses the
existing `activity_logs` indexes on organization + request time and filters on
`incidentId IS NULL`; tenant row-level security is unchanged.

## 4. Test results

| Check | Result |
| --- | --- |
| Phase 4 export/retention unit tests | 14 / 14 passed |
| Phase 4 enterprise integration tests (export, summary, retention, sweep, isolation, authorization) | 15 / 15 passed |
| Frontend unit tests | 14 / 14 passed across 5 files |
| Backend builds (`shared-types`, `control-api`) | Passed |
| Backend type check (`tsc --noEmit`) | Passed |
| Frontend type check | Passed |
| Full control-api suite | 288 passed, 11 failed — 8 Phase 3 auth/MFA isolation tests, 2 Phase 7 WAF snapshot tests and 1 Phase 17 onboarding test, all pre-existing and none in Activity Logs |

Observed end to end in the local workspace, with the control API, event
processor, database and browser running:

| Check | Result |
| --- | --- |
| Real event ingestion and database persistence | Four collector requests stored with request ID, event ID, source IP, method, path, status, action, reason, response time, duration, service, severity and source |
| Consistency with Security Events | Join on organization + event ID: BLOCK ↔ BLOCKED, ALLOW ↔ ALLOWED, LOG ↔ LOGGED, CHALLENGE ↔ CHALLENGED; identical severities; all four events non-simulated |
| Filtering and pagination | The list showed "Showing 1–4 of 4 requests"; changing the range to Last 30 days re-queried the summary and list; a website filter with no rows produced the filtered empty state. The full filter matrix (search, severity, status, action, method, service, source) is covered by the integration tests rather than by scripted browser clicks. |
| CSV export | 15 headers exactly; ISO UTC timestamps; empty cells for unreported fields; row with status 200 and action "Logged" proves no status-based inference; BOM and CRLF present |
| Gateway telemetry | The summary card rendered the Gateway Health service output: one delayed gateway, one unknown, with last event times and received counts |
| Data freshness | Latest request time on the summary matched the newest stored row |
| Retention | Dialog rejected 3 days with "Enter a whole number of days between 7 and 3650"; saving 30 days updated the card, cutoff and audit row; restored to 90 days |
| Unauthorized access | A role without `security_event:read` saw the access-denied view with no data; analyst and viewer roles saw the export and read-only retention card, with no configure action |
| Empty state | A website filter with no rows showed zero counts and "No activity matches these filters" with reset actions, while retention still reported the organization-wide stored count |
| Error state | With the control API stopped, the summary and list showed "Workspace data could not be loaded" with Retry; after restart, Retry recovered the rows |

Tenant isolation, export scoping, retention purge behaviour and authorization
are covered by the 15 Phase 4 integration tests; cross-tenant access was not
re-run through the browser in this phase.

## 5. Performance considerations

- **Bounded export.** The export reads at most 50,000 rows and reports
  truncation instead of exhausting API memory on a large tenant. The CSV is
  built in memory from that bounded set.
- **One query shape.** List, summary and export share the same filter builder, so
  the three views cannot drift apart and the same indexes serve all of them.
- **Aggregation in the database.** Counts and website breakdowns use `count`,
  `groupBy` and `aggregate`; rows are not loaded into the API to be counted.
- **Indexed access.** Filters and ordering use the existing organization +
  request time, website + request time, status, action, severity, data source,
  request ID and event ID indexes where the predicate allows.
- **Batched deletion.** The sweep deletes in batches of 5,000 inside one tenant
  transaction, so a large purge does not hold a single long transaction over the
  whole table.
- **Cheap scheduling.** The sweep runs every six hours by default, skips
  organizations with no activity rows, refuses to overlap with itself and uses
  an unref'd timer so it cannot keep the process alive.
- **Gateway telemetry reuse.** The summary asks Gateway Health for up to 200
  gateways once per request instead of recomputing heartbeat state.
- **Audit writes** are one row per export, retention change or non-empty purge,
  not one row per exported or deleted record.

## 6. Known limitations

1. **Export is synchronous and capped.** Above 50,000 matching rows the file is
   truncated and flagged; there is no background export job yet.
2. **Retention is organization-wide.** There is no per-website or per-source
   override, and no archive step before deletion.
3. **Incident-linked rows never expire.** This is intentional evidence
   preservation, but it means the stored count can exceed what the window alone
   would suggest.
4. **Retention never runs on demand from the UI.** Cleanup is schedule-only;
   changing the window affects the next sweep.
5. **Timestamps differ by surface.** The screen renders and labels the
   organization timezone; the CSV uses ISO 8601 UTC.
6. **Unknown gateway state is not a fault.** A gateway with no stored signal
   shows Unknown and no event count rather than an inferred status.
7. **Gateway source is unverified here.** The gateway Go source is outside the
   versioned repository and no Go toolchain is available, so gateway-side
   changes are uncompiled. Phase 4 did not change gateway code.
8. **No live gateway traffic yet.** Verification used real collector ingests,
   which follow the same contract, but production traffic should still confirm
   field population.
9. **Pre-existing test failures.** Eleven failures in the full control-api suite
   belong to other modules and predate this phase; Activity Logs tests all pass.
10. **Local verification rows.** The four ingest-verification requests remain in
    the local development database; they are real rows, not demo data.

## 7. External gateway dependencies

- Activity Logs, the export, the summary and retention operate entirely on rows
  already stored by ShieldX. If the gateway stops reporting, existing rows remain
  readable and the summary simply stops advancing; freshness shows the gap.
- The gateway must continue to report the documented request fields (request ID,
  method, path, request time, source IP, status, action, reason, response time,
  duration, responding service, severity, data source, event ID). ShieldX does
  not derive any of them.
- Field-level gaps are shown as empty in the CSV and as "Not recorded" or
  "Not available" on screen. They are never back-filled with a guess.
- Gateway heartbeat and ingest telemetry come from the verified Gateway Health
  service. A gateway that has never reported is Unknown, not healthy.
- No live gateway traffic was run for this phase, and no claim of attack
  protection is made: the protection component and its operation were not
  independently verified here. The Activity Logs module reports what the source
  recorded; it does not itself block, challenge or allow traffic.
- The gateway Go changes from earlier phases remain uncompiled on this machine
  because the source is outside the versioned repository and no Go toolchain is
  installed. This is unchanged by Phase 4.
