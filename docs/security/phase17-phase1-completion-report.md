# Phase 1 — Activity Logs: Audit & Core Implementation Report

Date: 29 December 2026
Scope: ShieldX Website Activity Logs, fed by real gateway telemetry
Status: **Phase 1 complete. Phase 2 not started.**

---

## 1. What already existed before this phase

The activity pipeline was already in place and working; the gaps were in field
coverage and in the screen.

- **Ingestion endpoint** for external producers: bearer-token authenticated,
  batch validated, rate limited, de-duplicated, returning `202` with accepted and
  duplicate counts.
- **Event bus** between the collector and the processing service.
- **Event processor** writing one security event and one activity row per event in
  a single database transaction, so the two views can never disagree.
- **Incident correlation**: qualifying events create or attach to an incident, and
  the activity row is linked back to it.
- **Activity Logs table and tenant isolation**: tenant column, row-level security
  policy, and a scoped query helper.
- **Activity Logs API**: list and detail endpoints with website, status, action,
  data-source, date-range, search, and pagination support.
- **Activity Logs screen** with a five-column table, filters, and a detail dialog;
  plus an *Activity history* card on each website's security page.

## 2. What was missing and is now implemented

| Gap | Resolution |
| --- | --- |
| Source IP, severity and rule were only trace metadata | Promoted to real, nullable columns and shown in the list and detail views |
| Challenge and log were both stored as one generic value | Separate `CHALLENGED` and `LOGGED` actions; the older value is kept for existing rows |
| Screen showed only 5 of the 13 requested fields | Table now shows request time, website name + domain, method + path, request ID, source IP, status, action, reason, response time, responded-at, responding service, severity and source |
| API had no severity filter | Added, with a matching UI filter |
| Search missed source IP and rule | Search now covers request ID, path, source IP, rule, service and source |
| Detail dialog was missing method, path, source IP, rule and severity | Added; 16 labelled fields plus reason and related incident |

## 3. Field mapping (verified)

Every persisted field is taken from the source event, never derived from the
status code.

| Field | Storage | Missing value |
| --- | --- | --- |
| Event ID | Trace metadata on the activity row | Not applicable (required on ingest) |
| Request ID | `requestId` | Empty string, shown as "Request ID not available" |
| Organization ID | `organizationId` | Not applicable (required) |
| Website ID | `websiteId` | Null; website shown as "Not available" |
| Gateway ID | Trace metadata | Not applicable (required) |
| Occurred at | `requestAt` (derived from response time and duration when both exist) | Falls back to the event time |
| Source IP | `sourceIp` | Null → "Not available" |
| Method | `method` | Empty string → "Not available" |
| Path | `path` | Empty string → "Not available" |
| Status code | `statusCode` | Null → "Not available" |
| Action | `action` | `UNKNOWN` |
| Action reason | `actionReason` | Null → "Not available" |
| Response at | `responseAt` | Null → "Not available" |
| Duration | `durationMs` | Null → "Not available" |
| Responding service | `respondingService` | Null → "Not available" |
| Severity | `severity` | Null → "Not available" |
| Rule ID | `ruleId` (and trace metadata) | Null → "Not available" |
| Data source | `dataSource` | Always set (`gateway` for collector-ingested events) |

## 4. Database changes

One new migration:

- Added two values to the action type: `CHALLENGED` and `LOGGED`. The previous
  `REPORTED` value remains so rows written earlier still load.
- Added three nullable columns: `sourceIp` (max 45 characters), `severity`,
  and `ruleId` (max 128 characters).
- Added an index on organization + severity for the new filter.

All new columns are nullable on purpose: an older producer that does not report
them still ingests, and the screen shows "Not available" instead of inventing a
value. Tenant row-level security and the existing indexes are unchanged.

## 5. APIs

No new routes and no permission changes.

- `GET /organizations/:id/activity-logs`
  - New `severity` filter.
  - Search extended to source IP and rule ID.
  - Existing website, status, action, data-source, date-range, pagination and
    timezone behaviour unchanged.
- `GET /organizations/:id/activity-logs/:activityLogId`
  - Returns the new fields with the website and incident summaries.

Both endpoints remain tenant-scoped; a row from another organization returns
`404`, not a permission error that would reveal it exists.

## 6. Frontend changes

- **Activity Logs list**: twelve columns as specified, in the organization
  timezone, with the request target and request ID grouped, and severity and
  source visible without opening a row.
- **Filters**: website, status, action (allowed / blocked / challenged / logged /
  reported / unknown), severity, data source, date range, and free-text search.
- **Detail dialog**: request ID, website, request and response timestamps,
  duration, method, path, source IP, status, responding service, rule ID,
  severity, reported action, data source, action reason, related incident.
- **Website security page**: activity action labels now include challenged and
  logged, with matching badge tones.
- **Honesty cues**: the page states that actions are reported by the source and
  never inferred from status; unknown actions get an explicit explanation.

## 7. Consistency with Security Events

Activity rows and security events are written from the same validated event in
the same transaction. They share the event ID, organization, website, action,
severity, source IP and rule, so a record cannot appear in one view with
different facts in the other.

## 8. Tests and verification

| Check | Result |
| --- | --- |
| Event processor unit tests (mapping, no-inference, missing fields) | 24 / 24 passed |
| Security contracts tests | 11 / 11 passed |
| Database package build | Passed |
| Event processor build | Passed |
| Control API build | Passed |
| Frontend type check | Passed |
| End-to-end ingest of a four-event batch | `202`, accepted 4, duplicates 0 |
| Rows visible in the screen with all fields | Verified |

End-to-end results:

- Block: `403`, `BLOCKED`, critical, source IP `203.0.113.44`, rule `942100`,
  42 ms, `shieldx-gateway`, reason "SQL injection pattern matched CRS rule
  942100".
- Challenge: `429`, `CHALLENGED`, medium, reason reported.
- Log: `200`, `LOGGED`, low — deliberately not shown as allowed.
- Allow: `200`, `ALLOWED`, info, no reason and no responding service, both shown
  as "Not available".
- The blocking event was correlated into an incident and linked in the detail
  dialog.

## 9. Data-handling guarantees

- No request or response bodies, headers, cookies, tokens, credentials or payment
  data are stored.
- Reasons are short, source-provided strings capped at 500 characters.
- No hardcoded or simulated records are used as live data. The only test rows are
  the four ingest-verification rows in the local development database.
- Actions are never inferred: a `403` is not blocked and a `200` is not allowed
  unless the source said so.

## 10. Remaining issues

1. **Gateway code not compiled here.** The gateway and AI service are outside this
   repository and there is no Go toolchain on this machine, so gateway-side
   changes are unverified; the collector contract they must follow is documented.
2. **No live gateway traffic yet.** The end-to-end proof used a real collector
   ingest, which exercises the same contract and processing path, but production
   gateway traffic should be run to confirm field population in the field.
3. **Local verification rows.** Four rows from the verification batch are still in
   the local database. They are real ingest results, not demo data, and can be
   removed on request to restore the empty state.
4. **Legacy action value.** `REPORTED` remains selectable in the filter for rows
   written before the split; it disappears as older rows age out.

Phase 2 has not been started.
