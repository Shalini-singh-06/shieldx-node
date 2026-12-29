# Phase 2 — Activity Logs: Advanced Search & Investigation Report

Date: 29 December 2026
Scope: ShieldX Website Activity Logs, fed by real gateway telemetry
Status: **Phase 2 complete. Phase 3 not started.**

---

## 1. What this phase adds

Phase 1 made the Activity Logs screen complete and honest about what the source
reported. Phase 2 makes it usable for investigation: an analyst can now find one
specific request out of many, narrow the list with precise filters, and open a
request to see exactly what happened to it and when — without ShieldX guessing.

- **Advanced search** across request ID, event ID, website name, domain and
  source IP (plus path, rule, service and source).
- **Eight filters**: website, date range, severity, HTTP status, action, HTTP
  method, responding service and data source.
- **Date presets** — Today, Last 24 hours, Last 7 days, Last 30 days — resolved
  on the server in the organization's own timezone.
- **Request detail panel** with a six-step request timeline.
- **Pagination** with a range label and page controls.

## 2. What was missing and is now implemented

| Gap | Resolution |
| --- | --- |
| Search could not find a request by event ID, website name or domain | Search now covers request ID, event ID, website name and domain as well as path, source IP, rule, service and source |
| No filter for HTTP method or responding service | Added, populated from the values actually present in the organization's data |
| Date range was a fixed rolling window converted on the client | Presets are resolved on the server in the organization timezone; *Today* starts at local midnight |
| Detail view was a flat dialog with no sense of sequence | Replaced by a side panel with a six-step timeline and grouped detail sections |
| A request could not be traced back to its security event | The row stores the source event ID and the panel shows the matching security event |
| Link time to an incident was not recorded | Stored when ShieldX links a row to an incident; older links show "Time not recorded" instead of a guess |

## 3. Advanced search and filters

Search is a single box that matches, case-insensitively, against:

- request ID
- event ID
- website name
- website domain
- request path
- source IP
- rule ID
- responding service
- data source

Typing is debounced, so the list updates once the analyst pauses rather than on
every keystroke.

Filters combine with search and with each other. Any filter change returns to the
first page, and a *Reset filters* action appears whenever anything differs from
the default.

| Filter | Options |
| --- | --- |
| Date range | Today, Last 24 hours, Last 7 days (default), Last 30 days |
| Website | All websites, or one website |
| Severity | All, Critical, High, Medium, Low, Info |
| HTTP status | All, or a common status code list |
| Action | All, Allowed, Blocked, Challenged, Logged, Reported, Unknown |
| HTTP method | All, or a method present in the data |
| Responding service | All, or a service present in the data |
| Data source | All, or a source present in the data |

## 4. Date ranges and timezone

- **Today** begins at midnight in the organization's timezone and ends now.
- **Last 24 hours / 7 days / 30 days** are exact rolling windows from now.
- If a caller supplies an explicit start and end, those take precedence over a
  preset.
- The organization timezone drives both the ranges and how every timestamp is
  displayed. An unknown timezone falls back to UTC rather than failing.
- Daylight-saving transitions on both sides of a change are covered by tests.

## 5. Request detail panel

A right-side panel opens when a row is selected (click, Enter or Space), and
stays on the row it was opened from.

**Request timeline** — six steps, each with its own timestamp, a badge showing
where that time comes from, and a short explanation:

1. **Request observed** — the connected gateway's source event time.
2. **Security evaluation** — rule, severity and decision as reported.
3. **Action reported** — the action and reason the source reported.
4. **Response recorded** — the source response time, status and duration.
5. **Event ingested into ShieldX** — when ShieldX received and stored the event.
6. **Incident linked** — when ShieldX linked the row to an incident.

Badges distinguish **Gateway** times (reported by the connected source) from
**ShieldX** times (recorded inside ShieldX when it ingested or linked the row).
A step with no stored time shows **Time not recorded**; times are never estimated
or filled in.

**Detail sections**:

- *Request information* — request ID, event ID, method, path, source IP, gateway
  event time, request time, website.
- *Response information* — status, response time, duration, responding service.
- *Security decision* — reported action, reason, rule, severity, data source.
- *Event metadata* — gateway ID, category, rule, ingestion time, raw activity and
  security-event metadata.
- *Related security event* — the matching security event, with a link to the
  Security Events screen.
- *Related incident* — a link to the incident, or "link time not recorded" for
  rows linked before that timestamp existed.

## 6. Data and honesty guarantees

- **No inferred actions.** A `403` is not shown as blocked and a `200` is not
  shown as allowed unless the source explicitly reported that action. The panel
  says so in place for an unknown action.
- **No invented timestamps.** Every timeline step shows a stored time or
  "Time not recorded". Gateway and ShieldX times are labelled separately so they
  are never confused.
- **No demo data.** Every row is a real ingest result. The only rows in the local
  development database are four ingest-verification requests.
- **No sensitive payloads.** No bodies, headers, cookies, tokens, credentials or
  payment data are stored. Reasons remain short, source-provided strings.
- **Tenant isolation** is enforced in both the database and the API; a row from
  another organization returns not-found, not a hint that it exists.
- **Consistency with Security Events** is unchanged: both views are written from
  the same validated event, so the same request cannot show different facts in
  the two screens.

## 7. Database changes

One additive migration:

- Adds the source **event ID** so a row can be traced to its security event.
- Adds the **gateway event time** so the source's own timing is preserved
  separately from ShieldX ingestion time.
- Adds the **incident link time** so the timeline can state when ShieldX linked
  the row.
- Backfills all three from existing security events and incident links.
- Adds an index on organization + event ID for the detail lookup.

All three columns are nullable: older rows that never recorded the value still
load and display "Time not recorded" or "Not available". Existing indexes and
tenant row-level security are unchanged.

## 8. APIs

No new routes and no permission changes. The existing list and detail endpoints
were extended:

- **List**
  - New server-side date-range preset, so *Today* respects the organization
    timezone.
  - New HTTP method and responding-service filters.
  - Search extended to event ID, website name and domain.
  - Response now also returns the methods and responding services present in the
    data, which populate those filters.
- **Detail**
  - Returns the matching security event summary alongside the activity row.
  - Full activity metadata is returned unchanged.

Both endpoints remain tenant-scoped.

## 9. Frontend changes

- **Table** — twelve columns including duration and responding service, in the
  organization timezone, with the request target and request ID grouped. Rows are
  keyboard-accessible.
- **Filters and search** — the eight filters above plus debounced search, with a
  reset action.
- **Detail panel** — responsive side panel with the six-step timeline and grouped
  detail sections.
- **States** — skeleton loading, a distinct empty state for "no activity at all"
  versus "no match for these filters" (with reset), and an inline error with
  retry. The detail panel has its own loading, error and retry handling.

## 10. Tests and verification

| Check | Result |
| --- | --- |
| Timezone range tests (UTC, positive/negative offsets, DST both sides, unknown zone, rolling windows) | 11 / 11 passed |
| Activity Logs Phase 2 tests (search, filters, ranges, pagination, detail, isolation, authorization) | 9 / 9 passed |
| Event processor tests (mapping, no-inference, missing fields, new timestamps) | 24 / 24 passed |
| Security contracts tests | 11 / 11 passed |
| Backend builds (database, event processor, control API) | Passed |
| Frontend type check | Passed |

End-to-end results in the local workspace:

- Search by request ID, event ID, source IP, website name and domain each narrowed
  the list to exactly one matching request.
- The severity filter (Critical) narrowed the list to the blocked request.
- The *Today* preset returned the four same-day requests.
- A search with no match showed the filtered empty state with a reset action.
- Opening a request showed all six timeline steps with the correct Gateway and
  ShieldX badges; the incident step correctly showed "Time not recorded" because
  that pre-existing link has no stored link time.
- The detail panel showed the related security event and the related incident.
- No console errors.

## 11. Remaining issues

1. **Gateway code not compiled here.** Gateway-side changes are outside this
   repository and there is no Go toolchain on this machine, so they are
   unverified; the documented collector contract is unchanged.
2. **No live gateway traffic yet.** Verification used real collector ingests,
   which exercise the same contract and processing path, but production gateway
   traffic should still be run to confirm field population in the field.
3. **Local verification rows.** Four real ingest-verification requests remain in
   the local development database. They are not demo data and can be removed on
   request to restore the empty state.
4. **Older incident links.** Rows linked before the link time was recorded show
   "Time not recorded" rather than a back-filled guess.

Phase 3 has not been started.
