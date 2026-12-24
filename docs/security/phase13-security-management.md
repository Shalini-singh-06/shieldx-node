# Phase 13 — Centralized security management

Phase 13 adds organization-level security management on top of the existing website, policy,
WAF, rate-limit, IP, bot and event modules. It does **not** replace them: every new surface reads
or reuses the existing records, and no duplicate organization, website or policy tables were
introduced.

Scope of this phase:

- Multi-domain websites with stored DNS verification and SSL status.
- Reusable policies assigned to multiple websites, with per-website mode and overrides.
- Development / Staging / Production separation per website record.
- Production change approval, policy validation, versioning and rollback.
- Organization-wide security overview, per-website posture, environment comparison.
- Stored security reports (CSV / PDF) plus the existing live exports.
- Tenant isolation, RBAC, audit logging and encrypted origin secrets inherited from earlier phases.

## Data model additions (additive migration)

| Type | Purpose |
| ---- | ------- |
| `EnvironmentType` enum (`DEVELOPMENT`, `STAGING`, `PRODUCTION`) | Stored on `Website.environment`; each environment is a separate website record with its own domain and origin. |
| `PolicyAssignment` | Links a reusable policy to a website. Optional `mode` overrides the policy mode; `overrides` holds per-assignment tuning; `enabled` toggles it. |
| `PolicyApproval` | Pending / approved / rejected decision for a production assignment, update, removal or promotion. Stores the exact payload that will be applied. |
| `Report` extensions (`scope`, `environment`, `rangeStart`, `rangeEnd`, `rowCount`, `summary`) | Persists a point-in-time report snapshot in the organization workspace. |

Existing enums reused: `ReportScope` (`ORGANIZATION`, `WEBSITE`, `ENVIRONMENT`),
`ReportStatus` (`READY`, `GENERATING`, `SCHEDULED`), `ReportFormat` (`PDF`, `CSV`, `JSON`).

## Permissions

New permission keys:

- `policy:approve`
- `environment:read`, `environment:write`
- `report:read`, `report:write`

Role mapping:

| Role | New permissions |
| ---- | --------------- |
| `OWNER` | all of the above |
| `ADMIN` | all of the above |
| `SECURITY_ANALYST` | `policy:write`, `environment:read`, `report:read`, `report:write` (cannot approve) |
| `OPERATOR` | `environment:read`, `environment:write`, `report:read`, `report:write` |
| `VIEWER` | `report:read`, `environment:read` (read-only) |

Production approval additionally requires a different approver than the requester, except for an
`OWNER`, who may approve their own request. This is enforced in `PoliciesService.approve`.

## API endpoints

All routes are under `/api/organizations/:orgId` and require a session, CSRF token on mutations,
organization membership and the listed permission. Responses are tenant-scoped by PostgreSQL RLS.

### Security overview and per-website posture (`security` module)

| Method | Route | Permission | Notes |
| ------ | ----- | ---------- | ----- |
| `GET` | `/security-overview?days=&environment=&websiteId=` | `analytics:read` | KPI counts, attack categories, traffic, incidents, SSL summary. |
| `GET` | `/websites/:websiteId/security-status?days=` | `website:read` | Protection state, domains, certificates, assignments, categories, traffic totals. |
| `GET` | `/websites/:websiteId/security-events?days=&limit=&offset=&severity=&action=&category=&simulated=` | `security_event:read` | Paginated events for one website. |
| `GET` | `/environments?days=` | `environment:read` | Per-environment counts (websites, protected, policies, assignments, events). |
| `GET` | `/environments/comparison?days=&environments=` | `environment:read` | Side-by-side environment comparison, up to three environments. |

### Stored reports

| Method | Route | Permission | Notes |
| ------ | ----- | ---------- | ----- |
| `GET` | `/security-reports?limit=&offset=&scope=&environment=&websiteId=&search=` | `report:read` | Paginated report history. |
| `POST` | `/security-reports` | `report:write` | Generates synchronously from stored rows; body: `name`, `format`, `scope`, `websiteId`, `environment`, `days` or `rangeStart`/`rangeEnd`. |
| `GET` | `/security-reports/:reportId` | `report:read` | Report including the persisted `summary`. |
| `GET` | `/security-reports/:reportId/download?format=csv\|pdf` | `report:read` | Binary download. Never re-queries the database. |
| `DELETE` | `/security-reports/:reportId` | `report:write` | Removes the stored snapshot. |

`POST /security-reports` validates that a `WEBSITE` scope report targets a website in the
organization and that an `ENVIRONMENT` report names a valid environment.

### Policy assignments and approvals (`policies` module)

| Method | Route | Permission | Notes |
| ------ | ----- | ---------- | ----- |
| `GET` | `/policies/assignments?limit=&websiteId=&environment=` | `policy:read` | Assignment list with website and policy context. |
| `POST` | `/policies/:policyId/assign` | `policy:write` | Body: `websiteId`, optional `mode`, `enabled`, `overrides`, `note`. Production websites return `{ applied: false, requiresApproval: true, approval }`. |
| `PATCH` | `/policies/assignments/:assignmentId` | `policy:write` | Same approval behaviour when the target website is in Production. |
| `DELETE` | `/policies/assignments/:assignmentId?note=` | `policy:write` | Approval required in Production. |
| `POST` | `/policies/:policyId/promote` | `policy:write` | Body: `fromEnvironment`, `toEnvironment: 'PRODUCTION'`, `targetWebsiteIds`, `note`. All targets must be Production websites. |
| `GET` | `/policies/approvals?limit=&status=&policyId=` | `policy:read` | Approval queue. |
| `POST` | `/policies/approvals/:approvalId/approve` | `policy:approve` | Applies the stored payload inside a transaction and writes an audit entry. |
| `POST` | `/policies/approvals/:approvalId/reject` | `policy:approve` | Records the decision and reason; nothing is applied. |

Production promotion validates the target websites, the policy environment and the target
environment before creating a pending approval. Approving re-checks that the website is still in
Production; if not, the request must be re-raised.

### Website environment

`POST /websites` and `PATCH /websites/:id` accept an optional `environment` field, and
`GET /websites?environment=` filters by it. The Dashboard website wizard exposes the same field.

## Protection state is derived, never claimed

`SecurityService.deriveProtectionState` computes the displayed state from stored records:

- `PROTECTED` only when `onboardingState === 'protected'`, `trafficVerifiedAt` is set **and**
  `proxyStatus === 'routing'`.
- Otherwise the website is reported as `CONFIGURATION_PENDING`, `SSL_PENDING`,
  `PENDING_VERIFICATION`, `FAILED` or `SUSPENDED` based on stored onboarding, certificate and
  website status.

The overview KPI "Protected websites" and the per-website protection badge use this derivation.
No screen hardcodes a protected count or presents a manual claim as gateway verification.

## Dashboard surfaces

| Route | Page | Purpose |
| ----- | ---- | ------- |
| `/` | Security overview | Existing KPIs plus gateway-verified Protected / Pending / Blocked / SSL-expiring cards and derived protection breakdown. |
| `/websites` | Websites | Environment column, Security posture action in the row menu and detail dialog. |
| `/websites/new` | Add website | Environment selector (Development default) carried through the wizard into the API call. |
| `/websites/:websiteId/security` | Website security | Protection state, domains, SSL certificates, applied policies, attack categories, filterable events. |
| `/policies` | Security policies | Policy list, assignment, production promotion, approval queue. |
| `/environments` | Environments | Environment cards and comparison table. |
| `/reports` | Reports | Stored security reports tab (generate, list, CSV/PDF download, delete) and the legacy live exports tab. |

Sidebar entries are permission-gated: Security Policies (`policy:read`), Environments
(`environment:read`) and Reports (`report:read`).

## Tests

`apps/control-api/test/phase13.integration.spec.ts` covers multi-site creation with environments,
domain verification, organization isolation, role checks, policy assignment, production approval
enforcement, environment separation, report generation/download and API validation. `rbac.spec.ts`
covers the new permission keys and the analyst cannot-approve rule.

## Limitations (honest status)

- **Live gateway WAF end-to-end proxying is not verified in this phase.** The gateway integration
  is exercised by earlier phases against a local origin; no Juice Shop / public target was running
  during Phase 13 verification. "Protected" therefore means stored gateway verification, not a live
  third-party penetration test.
- SSL certificates are locally simulated (see Phase 5). No public CA is contacted.
- Reports are generated synchronously and stored as JSON; there is no scheduled/background report
  runner or email delivery. `ReportStatus.SCHEDULED` / `GENERATING` exist for future use.
- PDF generation uses a dependency-free writer; layout is intentionally simple (tables of the
  stored summary) and is not a designed brand report.
- No cloud deployment, secret manager, HA or multi-region claim.
