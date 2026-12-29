# Phase 5 — Product Review: End-to-End Customer Journey

Date: 29 December 2026
Scope: ShieldX customer journey, dashboard, websites, monitoring, incidents,
reporting and UI/UX
Status: **Review complete in the local workspace. Two honesty/consistency
defects were fixed during the review; no screens were redesigned.**

---

## 1. Review method

The review was run against the local control API, the local event processor and
the demo organization `northwind-demo` (Europe/Berlin), signed in as the owner.
Every screen was opened in the running frontend and read from the DOM, not from
the source alone.

Reviewed flow:

Signup / login → Organization setup → Website registration → Gateway
association → Dashboard → Activity Logs → Request investigation → Incident
management → Reporting.

Screens opened:

- `/login`, `/register`, `/verify-email`, `/forgot-password`
- `/onboarding`, `/onboarding/*`
- `/overview` (Security Overview)
- `/websites`, `/websites/new`, website Security posture detail
- `/activity-logs`, `/events`, `/gateway-health`
- `/investigation`, `/investigation/:eventId`
- `/incidents`, incident detail, `/incidents/reports`, `/incidents/sla`
- `/reports`
- `/executive`, `/security-health`
- `/docs`

Constraints kept:

- No screen was redesigned. Only the defects listed in section 6 were changed.
- Every figure quoted below came from stored rows in the demo organization.
- The demo data set is explicitly marked `SIMULATED` in the event list and in
  investigation evidence. No live production traffic was processed.
- The review does not make an independent security claim. "Protected" is a
  product state derived from gateway telemetry, not a third-party audit result.
- Viewport for the walkthrough was 1004 × 898 (desktop). Mobile breakpoints were
  inspected in code but not exercised end to end in this pass.

---

## 2. Features completed and verified

### 2.1 Account and organization setup

- Registration, email verification, login, MFA, forgot-password and the
  public-only route guard exist and are wired to the control API.
- The onboarding wizard stores organization, security, profile, team and
  preference data. `/onboarding` resumes at the correct step.
- The demo organization reports "Onboarding complete" with one step skipped
  ("1 skipped"), which is shown rather than hidden.
- Tenant scope comes from the authenticated organization context, not from a
  client-supplied organization id in the request body.

### 2.2 Website registration

- `/websites/new` is a three-step flow: Property → Protection → Review.
- It writes the website and its origin to the control-plane database and states
  plainly that DNS and TLS are **not** provisioned by the wizard:
  "The website and origin records are stored; DNS and TLS are not provisioned by
  this wizard."
- Domain input strips protocol and path; invalid input is rejected client-side.
- Created websites appear immediately in `/websites` with environment, mode,
  region and origin.

### 2.3 Gateway association and telemetry

- Optionally configured gateways appear in `/gateway-health` with status,
  last verified signal, last event, events received, associated websites and
  alerts.
- Status comes from a verified heartbeat or an accepted ingest batch. Past
  events alone are explicitly **not** treated as proof that a gateway is
  currently reporting: "past traffic is not proof the gateway is currently
  reporting."
- Demo state at review time: 0 Healthy, 0 Delayed, 1 Offline, 1 Unknown.
  - `gw-demo-eu-01` — Unknown, no verified signal yet, last event 09:24,
    48 events received, linked to both websites.
  - `edge-local-audit` — Offline, last event 06:26, 4 events received.
- The four status buckets, the "1 need attention" summary and the explanatory
  banner all agree with the table rows.

### 2.4 Security Overview dashboard

- Every KPI is aggregated from stored rows: 52 events in the 7-day window, 48 of
  them simulated; 9 allowed, 29 blocked, 9 challenged, 5 logged-only; 29 blocked
  requests; 0 certificates expiring within 30 days.
- The page says "Unavailable metrics stay empty rather than being estimated."
- Event trend, attack categories, top websites and incident list are populated
  from the tenant event and incident stores.
- Demo events are labelled `SIMULATED` in the event list; the simulated count is
  shown directly under the recorded-events KPI.
- After the fix in section 6.1, protected websites read **0** and pending
  verification reads **2**, matching both website detail pages.

### 2.5 Websites list and website detail

- `/websites` shows 2 websites, both `Configuration Pending`, with environment,
  mode, region, origin and added date.
- The row menu reaches Security posture, pause/resume and delete actions.
- Website detail shows protection state, onboarding state, proxy routing,
  gateway telemetry, domain/certificate state, request history and
  website-scoped reporting.
- Protection copy is explicit: "A website is only marked Protected after the
  gateway verifies live traffic."
- After the fix, the list and detail page use the same derived protection state,
  including telemetry. There is no remaining "Protected" badge on a website
  whose gateway is Offline or Unknown.

### 2.6 Activity Logs

- `/activity-logs` shows 4 stored requests for the demo organization, with
  allowed / blocked / challenged / logged-only / high-severity counts, a
  website-wise breakdown, gateway telemetry and freshness.
- Every column is sourced from stored fields. A 200 is not turned into Allowed
  and a 403 is not turned into Blocked.
- Filters cover date range, website, severity, status, action, method, service
  and source IP, and the summary recalculates from the filtered set.
- The page warns when the connected gateway is offline: "Gateway is offline, so
  new activity is not reaching ShieldX."
- CSV export writes the filtered rows and is audited; the row count and
  truncation flag are reported (Phase 4).

### 2.7 Request investigation

- `/investigation` accepts an event id, request id or source IP.
- A lookup returns the stored verdict, action, intel score, primary signals,
  exemption state, the request line, severity, rule id, an explanation
  ("blocked at the edge by WAF rule 942100; the protected origin never received
  it"), a recommended next step and an evidence table.
- Simulated enrichment is labelled: "ASN/country/reputation values are simulated
  enrichment only and were not used as the sole reason for classification."
- The investigation result is read-only and does not claim to change gateway
  behaviour.

### 2.8 Incident management

- `/incidents` shows 4 unresolved incidents, 1 unassigned, 1 SLA breach and a
  mean-time-to-resolve of "—" because nothing has been resolved yet.
- Status, severity, priority, SLA state and owner are visible in the queue; the
  filters cover every status, severity, priority and "SLA breached" /
  "Unassigned".
- Incident detail provides Change status, Severity, Priority, Assign, Link /
  merge, time elapsed, time to acknowledge, time to resolve, SLA remaining,
  overview, investigation, evidence, timeline, tasks and post-incident report.
- The full workflow is represented: Event → Incident → Assignment →
  Investigation → Resolution → Closure, including false positive and reopen.
- Demo incidents are prefixed `DEMO-INC-` so they cannot be mistaken for real
  detections. Two real pipeline incidents (`INC-000001`, etc.) are also present.
- `/incidents/reports` covers draft → in review → approved → finalized, and
  states that finalized reports are immutable.
- `/incidents/sla` states that changing targets requires
  `incident:sla:configure`; the owner sees the targets read-only in this build.

### 2.9 Reporting

- `/reports` separates stored reports from live exports and states that stored
  reports capture the data at generation time.
- Stored report row: "Northwind API security summary", READY, organization
  scope, all environments, JSON, 22–29 Dec 2026, CSV/PDF actions.
- `/executive` and `/security-health` are derived views over stored evidence,
  not hand-written scores. The executive page shows its previous-period
  comparison, evidence coverage and per-KPI detail.
- Methodology is visible: Security Health states methodology v1.0.0, evidence
  coverage, connected weight and per-category deductions.

---

## 3. Incomplete features

These are real gaps, not review opinions.

1. **No live gateway in the demo.** One gateway is Unknown and one is Offline.
   As a result, no website can reach Protected, no fresh traffic is arriving and
   the demo shows a permanently "at risk" posture. This is honest, but it makes
   the happy path unreachable without a gateway deployment.
2. **DNS and TLS are not provisioned by website onboarding.** The wizard creates
   records only. The UI says so, but a customer expecting a working protected
   hostname will not get one.
3. **Stored report metadata is incomplete.** The READY report shows
   `ROWS 0` and `GENERATED —`. A report that is "ready to download" but has no
   generation timestamp and zero rows is not credible, even if the download
   works.
4. **Post-incident reports are empty.** The workflow exists, but there is no
   report in draft/review/approved/finalized state to demonstrate it.
5. **SLA settings are read-only for the demo owner.** The screen explains the
   missing permission; it cannot be exercised in this environment.
6. **Investigation has no browse/discovery path.** It requires an event id,
   request id or IP. An analyst arriving from the dashboard cannot click through
   to a specific request from the event modal (see section 5).
7. **No independent verification of protection.** Protection is a product
   state derived from gateway telemetry. There is no external scan, pen test or
   certificate validation backing the word "Protected".
8. **Mobile layouts were not exercised end to end.** Breakpoints exist in the
   components, but this pass only verified desktop.

---

## 4. UX gaps

- **No breadcrumb trail on most pages.** Incidents has an "All incidents" back
  link and a clear h1; the rest rely on the sidebar for location. Page titles are
  present and unique.
- **Two different words for the same state.** The dashboard says "Pending
  verification", the websites list says "Configuration Pending". Both map to the
  same derived state, but the customer sees two labels.
- **Event modal is a dead end.** It shows request, status, country, category,
  rule, event id, request id, gateway id and user agent, but has no
  "Investigate" link and no link to a related incident or request timeline. The
  only action is Close.
- **Request timeline is not reachable from the event list.** The investigation
  page shows the explanation and evidence, but there is no per-request timeline
  linking classification, enforcement and incident.
- **Investigation's empty state is a form.** "Start an investigation" gives no
  recent events, no suggestions and no example ids, so a new analyst has to
  leave the page to find an id.
- **Filters are not reflected in the URL** on the lists reviewed. Refreshing or
  sharing a filtered view loses the state.
- **Dashboard "Onboarding complete" sits next to 0 protected websites.** The
  banner is accurate about profile/team/organization steps, but a reader can
  easily read it as "protection is complete".
- **Counts across screens are hard to reconcile.** Security Overview says 52
  recorded events; Activity Logs says 4 requests. They are different stores and
  different gateways, and neither screen explains the relationship.
- **Empty states are generally actionable**, but incident reports, stored
  reports and post-incident reports mostly offer filters and a refresh rather
  than a "create the first report" action.
- **Loading states are present** (skeletons, "Checking your access…"), and the
  reviewed screens settled without console errors. No error boundary or retry
  was triggered during the walkthrough.

---

## 5. Duplicate functionality

1. **`/events` vs `/activity-logs`.** Both present request-level history for the
   same organization. They read different stores and show different totals (52
   events vs 4 requests), and both appear in the sidebar. A customer cannot tell
   which one is authoritative.
2. **`/reports` vs `/incidents/reports`.** Both generate and download reports;
   one is security reporting, the other post-incident reporting. The names and
   icons are close enough to be confused, and "Post-Incident Reports" is also
   linked from the incidents page header.
3. **`/overview` vs `/executive` vs `/security-health`.** Three posture views,
   three scores. Executive showed 50.9/100, Security Health 55/100 at the final
   recheck (56/100 earlier in the same pass), and the
   overview shows raw counts. The methodology differs and is documented, but the
   numbers are presented without a cross-reference.
4. **Incident detail tabs vs standalone incident pages.** Timeline, evidence and
   post-incident report exist both as tabs and as separate routes; the sidebar
   duplicates two of them.
5. **Website detail "Security posture" vs `/policies` / `/waf` /
   `/environments`.** Website posture is a read-only rollup of the same policy
   and telemetry evidence shown on the dedicated pages; that is reasonable, but
   the same protection label is rendered in four places and previously drifted.

---

## 6. Misleading or confusing screens, and fixes applied

### 6.1 FIXED — "Protected" disagreed with the website detail page

**Observed:** Security Overview showed 2 Protected / 100%, and the websites list
showed no pending sites, while both website detail pages said Configuration
Pending and their gateways were Offline/Unknown. The executive overview also
reported "Protected Websites 2/2 · 0 not gateway-verified".

**Cause:** dashboard, list and executive derived protection from the stored
`website.status` / `onboardingState` / `trafficVerifiedAt` fields only. Website
detail derived it from live gateway telemetry. A website verified in the past
stayed "Protected" after its gateway stopped reporting.

**Fix:**

- `security.service.ts` now builds the protection state for each website from
  `GatewayTelemetryService.websiteTelemetryInTransaction`, the same source the
  detail endpoint uses.
- `executive.service.ts` injects `GatewayTelemetryService`, adds
  `telemetryStatus` to `WebsiteRow`, rejects `OFFLINE` in `isGatewayVerified`,
  and enriches live (as-of-now, within 5 minutes) snapshots with per-website
  telemetry. Historical snapshots keep the stored verification timestamp
  because telemetry is not retained per snapshot.
- `executive.module.ts` imports `GatewayHealthModule`.
- `WebsitesPage.tsx` fetches the security overview and renders the derived
  protection label, tone and filter. It falls back to the stored status only if
  the overview request fails.
- `WebsiteSecurityPage.tsx` now says "The gateway is not reporting…" when
  telemetry is OFFLINE, instead of blaming incomplete verification.

**Verified after the fix:**

- Dashboard: 0 Protected, 2 Pending verification.
- Websites list: both `Configuration Pending`.
- Executive: "Protected Websites 0 / 2 · 2 website(s) are not
  gateway-verified", overall score 50.9/100 (down from 77.6).
- No screen now claims protection that the gateway is not currently reporting.

### 6.2 FIXED — "Active incidents" did not match the incident queue

**Observed:** the dashboard card was labelled "Open and investigating
incidents" and counted only `OPEN` + `INVESTIGATING` (3), while the incident
queue showed 4 unresolved incidents (including `CONTAINED`).

**Fix:** the dashboard now counts `OPEN`, `ACKNOWLEDGED`, `INVESTIGATING`,
`CONTAINED` and `REOPENED`, matching the unresolved set used elsewhere. The card
copy is "Unresolved incidents" and the empty state says "No unresolved
incidents".

### 6.3 REMAINING — reporting metadata is not believable

The READY stored report shows `ROWS 0` and `GENERATED —`. This is the most
visible remaining honesty problem. A customer cannot tell when the report was
generated or whether it contains anything. Needs a backend fix, not a copy
change.

### 6.4 REMAINING — two event stores presented without explanation

52 recorded events vs 4 activity requests is not a bug, but neither screen says
which store it reads or why the other is larger. This looks like data loss until
the customer reads the gateway telemetry panel.

### 6.5 REMAINING — three posture scores

50.9 (Executive) and 55 (Security Health at final recheck) are separate
methodologies, but the
same organization is shown two different "scores" without a cross-reference.
The pages explain their own methodology; they do not explain each other.

### 6.6 REVIEWED, ACCEPTABLE

- "Protected" is never asserted without a gateway-verified signal after the fix.
- Simulated events and simulated enrichment are labelled at row and evidence
  level.
- Gateway health explains that old events are not proof of current reporting.
- The footer states "ShieldX local control plane · tenant-scoped data only · no
  production traffic is processed."
- No body, cookie or token values are stored or rendered in the reviewed event,
  activity, investigation or incident screens. Request paths show query values
  redacted where the pipeline redacts them.

---

## 7. Highest-priority improvements

Ordered by customer impact, not by effort.

1. **Fix stored-report metadata (`ROWS`, `GENERATED`).** Do not label a report
   READY until it has a generation timestamp and a row count that matches the
   captured data. This is a visible trust defect.
2. **Reconcile the two event surfaces.** Either make `/activity-logs` the single
   request-history surface and demote `/events` to an engineering view, or add a
   one-line explanation on both screens naming the store, the gateway and the
   reason the counts differ.
3. **Add Investigate / Incident actions to the event modal.** One click from a
   stored event to its investigation and to any linked incident. This closes the
   largest workflow dead end.
4. **Unify the protection vocabulary.** Pick one label ("Pending verification"
   or "Configuration Pending") and use it on the dashboard, the websites list
   and the detail page.
5. **Make the dashboard/posture screens cross-reference each other.** State that
   Executive and Security Health use different methodologies, and link from one
   to the other.
6. **Give the demo a working gateway path.** Without one, the product's central
   promise — protection verified from live traffic — cannot be demonstrated end
   to end. A local gateway heartbeat/ingest replay is enough for a demo.
7. **Add a first-report empty state.** Incident reports and stored reports need a
   direct "create/generate" action, not just filters and Refresh.
8. **Exercise the mobile layouts.** The breakpoints exist; they need a real
   pass at 390 px before calling the UI responsive.

---

## 8. Product readiness assessment

**Internal / demo readiness: good, with one trust defect.**
The end-to-end journey exists and is connected to real stored data. The product
does not invent metrics, labels simulated data, distinguishes offline gateways
from healthy ones, and after the fix does not claim protection it cannot
currently verify. Navigation, page titles, forms, loading states, empty states
and the incident workflow are coherent. The two fixed defects were the only
places where the product actively contradicted itself.

**Customer-facing readiness: not yet.**
Three blockers remain:

1. The READY report with `ROWS 0` / `GENERATED —` undermines the reporting
   surface.
2. The demo has no healthy gateway, so the protected happy path cannot be shown.
3. DNS/TLS provisioning is explicitly out of scope for onboarding, which is fine
   for a control plane but must be clear in the sales/demo narrative.

**Security claims: appropriate.**
The product describes "Protected" as a gateway-verified state, not an audit
result. No screen claims independent verification, compliance certification or
production traffic processing. That restraint should be preserved.

**Recommended next phase:** fix reporting metadata, reconcile the event/log
surfaces, add event-to-investigation/incident links, and run one real gateway
through heartbeat + ingest so the verified-protection path can be demonstrated.

---

## 9. Verification performed

- `npm run typecheck` — frontend and `@shieldx/control-api` pass.
- `phase13.integration.spec.ts` — 9/9 pass.
- `phase15.integration.spec.ts` — 18/18 pass.
- Control API rebuilt from source and restarted from `dist/main.js`;
  `/health/live` returns 200.
- Browser re-verified after the fixes: `/overview`, `/websites`,
  website Security posture, `/executive`, `/security-health`, `/events`,
  `/activity-logs`, `/gateway-health`, `/investigation`, `/incidents`,
  incident detail, `/incidents/reports`, `/incidents/sla`, `/reports`.
- Reviewed at 1004 × 898. Mobile breakpoints not exercised.

---

## 10. Files changed in this phase

Control API:

- `apps/control-api/src/security/security.service.ts`
- `apps/control-api/src/executive/executive.service.ts`
- `apps/control-api/src/executive/executive.module.ts`

Frontend:

- `src/pages/websites/WebsitesPage.tsx`
- `src/pages/websites/WebsiteSecurityPage.tsx`
- `src/pages/overview/SecurityOverviewPage.tsx`

Documentation:

- `docs/security/phase5-product-review.md` (this file)
