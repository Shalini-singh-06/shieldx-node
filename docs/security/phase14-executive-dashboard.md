# Phase 14 — Executive security dashboard

Phase 14 adds an **Executive Security Dashboard** inside the existing ShieldX platform. It is an
additive module: it reads the organization, website, policy, incident, API-security, compliance and
report records created by earlier phases and introduces no duplicate organization, website or policy
tables.

Two dashboard experiences now coexist:

- **Security Team Dashboard** — the existing operational views (`/overview`, `/traffic`, `/events`,
  incidents, WAF, API security, …) for analysts, engineers and SOC staff. Unchanged.
- **Executive Dashboard** — a board-level view (`/executive/*`) for `OWNER`/`ADMIN` (CTO, CISO,
  senior management). It is gated behind `executive:read`, so analysts and other roles do not see it
  in the sidebar and receive `403` from the API if they call the endpoints directly.

Scope of this phase:

- 8 executive KPI cards with detail views, evidence and time period.
- A documented, evidence-based risk score with previous-period comparison, factor breakdown and
  recommendations; **Insufficient Data** when no factor has data.
- Executive-friendly business impact per incident, with no asserted financial loss or data exposure.
- Trend charts (risk, attacks, blocked/allowed, incidents by severity, protection coverage,
  resolution, high-risk findings) with `24h`/`7d`/`30d`/`90d`/custom and organization/website scope.
- Compliance control tracking for ISO/IEC 27001, SOC 2 and GDPR with status and evidence.
- Incident summary and executive detail.
- Prioritized recommendations derived from stored gaps.
- Stored executive reports (weekly, monthly, quarterly, posture, compliance, critical incident) as
  PDF and CSV.

## Data model additions (additive migration)

Migration: `20261223140000_phase14_executive_dashboard`.

| Type | Purpose |
| ---- | ------- |
| `ComplianceFramework` enum (`ISO_27001`, `SOC_2`, `GDPR`) | Framework a compliance control belongs to. |
| `ComplianceControlStatus` enum (`NOT_ASSESSED`, `COMPLIANT`, `PARTIALLY_COMPLIANT`, `NON_COMPLIANT`, `NEEDS_REVIEW`) | Recorded state of a control. New controls start `NOT_ASSESSED`. |
| `ExecutiveReportTemplate` enum (`WEEKLY_SUMMARY`, `MONTHLY_SUMMARY`, `QUARTERLY_SUMMARY`, `SECURITY_POSTURE`, `COMPLIANCE_SUMMARY`, `CRITICAL_INCIDENT`) | Distinguishes executive reports from security reports. |
| `ComplianceControl` model | Per-organization control row: framework, code, title, description, status, evidence URL/notes, owner, last-reviewed timestamp. Unique per `(organizationId, framework, code)`. |
| `Report.executiveTemplate` | Nullable enum column + index. Non-null marks an executive report; the security report list/detail/delete filter to `executiveTemplate: null`, so the two report types never mix. |
| `Organization.complianceControls` | Relation added to the existing organization model. |

Existing enums reused: `ReportFormat`, `ReportScope`, `EventSeverity`, `IncidentStatus`,
`EnvironmentType`, `ApiFindingStatus`.

## Permissions

New permission keys:

- `executive:read`
- `compliance:read`
- `compliance:write`

Role mapping:

| Role | New permissions |
| ---- | --------------- |
| `OWNER` | `executive:read`, `compliance:read`, `compliance:write` |
| `ADMIN` | `executive:read`, `compliance:read`, `compliance:write` |
| `SECURITY_ANALYST` | `compliance:read` (no executive access, no compliance write) |
| `SECURITY_OPERATOR` | `compliance:read` |
| `READ_ONLY_VIEWER` | `compliance:read` |
| `BILLING_MANAGER` | none of the above |

Executive report **create/delete** also require `executive:read`. This deliberately closes the old
path where `report:write` alone let a security analyst create an executive report. Download and
listing require `executive:read`. Compliance mutations require `compliance:write`.

## Risk score model

The score is a weighted average of six factors. Weights:

| Factor | Weight | Basis |
| ------ | ------ | ----- |
| Unresolved security incidents | 25 | Open critical/high/medium/low incidents in the period. |
| Open high-risk findings | 20 | Open critical/high/medium/low API findings. |
| Verified website protection | 20 | Share of websites with gateway-verified protection. |
| Compliance control coverage | 15 | Compliant controls plus half of partially-compliant controls. |
| Configuration weaknesses | 10 | Unverified protection, failed proxy, expiring/expired certificates. |
| Incident resolution time | 10 | Average hours to resolve, when resolved incidents exist. |

Rules enforced in `ExecutiveService.buildScore`:

- A factor with **no underlying data** is `null` and its weight is **redistributed** to the factors
  that do have data — it is never treated as zero.
- If **no** factor has data, the API returns `available: false`, `score: null`, `dataCompleteness: 0`
  and the UI shows **Insufficient Data**. No score is ever hardcoded or invented.
- `dataCompleteness` is the percentage of total factor weight that had data.
- Grade/level: `≥90 A Low`, `≥80 B Low`, `≥70 C Moderate`, `≥55 D Elevated`, `≥35 E High`, else
  `F Critical`.
- Previous-period comparison recalculates the score over the immediately preceding equal-length
  window and reports `delta` and `direction` (`improving`/`declining`/`stable`/`unknown`).

Each factor carries a `status` (`healthy`/`elevated`/`critical`/`no_data`), `score`, `weight`,
`contribution`, `explanation` and `evidence` entries so the score can be defended.

## Business impact

`GET /executive/business-impact` returns recorded incidents with a deterministic
`potentialBusinessImpact` string built only from the incident's stored severity, status and asset.
`customerImpact` and the notes state explicitly that customer-data exposure and financial loss are
**not asserted** unless confirmed by recorded evidence. Nothing is estimated.

## Trends

`GET /executive/security-trends` returns per-bucket series. Each bucket recalculates the risk score
as of that bucket using incidents/findings as-of the bucket end and protection as of verification
timestamps. Compliance and configuration use the **current** snapshot because historical control
states are not retained. This limitation is returned in the response `note` and shown in the UI.

## Compliance model

- `POST /compliance/frameworks/initialize` creates the framework's control **stubs** as
  `NOT_ASSESSED`. It never marks anything compliant.
- The bundled catalog contains 9 ISO/IEC 27001 controls, 8 SOC 2 controls and 7 GDPR controls.
- Summary returns totals per framework: total, compliant, partially compliant, non-compliant,
  needs review, not assessed, missing evidence, review overdue, and a coverage percentage.
- Every response includes a note stating recorded progress is **not** a certification or compliance
  guarantee.

## API endpoints

All routes are under `/api/organizations/:orgId` and require a session, organization membership and
the listed permission. Mutations also require a CSRF token. Responses are tenant-scoped by
PostgreSQL RLS.

### Executive (`executive` module)

| Method | Route | Permission | Notes |
| ------ | ----- | ---------- | ----- |
| `GET` | `/executive/overview?days=&rangeStart=&rangeEnd=&websiteId=&environment=` | `executive:read` | 8 KPIs, score banner, top recommendations, compliance snapshot. |
| `GET` | `/executive/risk-score` | `executive:read` | Factors, weights, evidence, previous period, recommendations, limitations. |
| `GET` | `/executive/business-impact?days=&severity=&status=&limit=&offset=` | `executive:read` | Paginated executive incident impact. |
| `GET` | `/executive/security-trends` | `executive:read` | Bucketed trend series + totals. |
| `GET` | `/executive/compliance?framework=` | `executive:read` | Compliance summary for the executive view. |
| `GET` | `/executive/recommendations` | `executive:read` | Prioritized advisory actions + counts by priority. |
| `GET` | `/executive/incidents?days=&severity=&status=&attentionOnly=&limit=&offset=` | `executive:read` | Incident summary, attention list, paginated table. |
| `GET` | `/executive/incidents/:incidentId` | `executive:read` | Executive detail: summary, impact, timeline, status, team, actions. |
| `GET` | `/executive/reports` | `executive:read` | List stored executive reports. |
| `POST` | `/executive/reports` | `executive:read` | Generate PDF/CSV report; stores a snapshot in `Report`. |
| `GET` | `/executive/reports/:reportId` | `executive:read` | Report metadata. |
| `GET` | `/executive/reports/:reportId/download?format=pdf\|csv` | `executive:read` | Streams the stored report (`application/pdf` or `text/csv`). |
| `DELETE` | `/executive/reports/:reportId` | `executive:read` | Delete an executive report. |

### Compliance (`compliance` module)

| Method | Route | Permission | Notes |
| ------ | ----- | ---------- | ----- |
| `GET` | `/compliance/controls?framework=&status=&search=&limit=&offset=` | `compliance:read` | Paginated control register. |
| `GET` | `/compliance/summary?framework=` | `compliance:read` | Totals per framework + gaps. |
| `POST` | `/compliance/frameworks/initialize` | `compliance:write` | Create a framework's control stubs as `NOT_ASSESSED`. |
| `POST` | `/compliance/controls` | `compliance:write` | Create a control. |
| `GET` | `/compliance/controls/:controlId` | `compliance:read` | Read a control. |
| `PATCH` | `/compliance/controls/:controlId` | `compliance:write` | Update status, evidence, owner, review date. |
| `DELETE` | `/compliance/controls/:controlId` | `compliance:write` | Delete a control. |

## Dashboard pages

Navigation group **Executive** (`permission: executive:read`):

1. Executive Overview — `/executive`
2. Risk & Security Posture — `/executive/risk`
3. Business Impact — `/executive/business-impact`
4. Security Trends — `/executive/trends`
5. Compliance Overview — `/executive/compliance`
6. Incident Summary — `/executive/incidents`
7. Recommendations — `/executive/recommendations`
8. Executive Reports — `/executive/reports`

Each route is wrapped in `RequirePermission`, which hides the item from members without the
permission and refuses direct URL access with an access-denied state. All figures come from the
control API; nothing is mocked in the UI.

## Report generation

- Executive reports are stored in the existing `Report` table with `executiveTemplate` set and a JSON
  snapshot in `summary`, so a stored report is a point-in-time record.
- PDF output is generated dependency-free (no external PDF service); CSV is plain text/csv.
- Reports include period, score, incidents, impact, trends, compliance and priorities.
- Download and delete are organization-scoped; a tenant cannot download another tenant's report even
  with the id (returns `404`).

## Security and correctness controls

- **Tenant isolation:** all queries run through RLS and scoped helpers; the Phase 14 integration test
  proves cross-tenant reads fail.
- **RBAC:** executive views are `executive:read` only; analyst access returns `403`; compliance write
  requires `compliance:write`.
- **Date filtering:** range (`rangeStart`/`rangeEnd`) or `days`, capped at 365, applied in every
  aggregation.
- **Efficient aggregation:** counts and grouped queries rather than loading full tables into memory.
- **No sensitive leakage:** business impact text is intentionally non-committal; no origin
  credentials, tokens or keys are exposed.
- **Audit logging:** executive report create/delete and compliance mutations write audit entries.
- **No auto-remediation:** recommendations are advisory; no production configuration is changed.

## Verification

- `apps/control-api/test/phase14.integration.spec.ts` (9 tests): executive access for owner,
  analyst denial, Insufficient Data vs real score, compliance tracking without certification claim,
  business impact + date filters, risk/trend reflection, PDF/CSV export and report-list separation,
  and cross-tenant isolation.
- Dashboard typecheck and tests pass; full monorepo build passes.
- Full control-API suite passes (18 suites, 188 tests).

## Limitations

- **Simulated history:** trend risk scores use the current compliance/configuration snapshot per
  bucket because historical control states are not retained. This is disclosed in the response.
- **Local telemetry only:** with a fresh local database the executive pages show honest
  **Insufficient Data** unless demo data is seeded (`node scripts/demo/seed-demo.mjs`).
- **Protected means stored verification:** "Protected"/verified protection is based on stored
  onboarding, traffic verification and gateway routing, not a live penetration test.
- **No compliance guarantee:** control status is self-recorded evidence tracking, not a certification
  or audit opinion.
- **No public deployment:** no TLS domain or cloud credentials were available, so the dashboard was
  verified at build/test level, not against a public URL.
