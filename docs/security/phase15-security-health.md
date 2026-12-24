# Phase 15 — Evidence-based Security Health Score

Phase 15 adds an **evidence-based Security Health Score** (0–100) to the existing ShieldX
platform. It is an additive module: it reads websites, policies, policy assignments, SSL
certificates, incidents, API endpoints/findings/policies, compliance controls and integration
records created by earlier phases. It adds no duplicate website, policy, incident or compliance
tables.

The score answers one question — *how healthy is the evidence we hold about this organization's
security posture?* — and is deliberately conservative:

- **Higher is better.** 90–100 Excellent, 75–89 Good, 60–74 Needs Improvement, 40–59 At Risk,
  0–39 Critical. Thresholds are stored per organization and configurable by admins.
- **Missing evidence never counts as a pass.** Every category distinguishes `PASS`, `FAIL`,
  `MISSING`, `STALE` and `NOT_CONNECTED` controls. A control with no evidence is not silently
  dropped from the denominator.
- **Coverage is separate from health.** A category can have a perfect score on the evidence it
  does hold and still be withheld because its *coverage* is too low. The overall score is published
  only when connected coverage meets the organization's minimum (default 50%).
- **The overall score is always computed** from the actual category scores and effective weights.
  Nothing is hardcoded and no category result is borrowed from another scope.

## Data model additions (additive migration)

Migration: `20261223160000_phase15_security_health`.

| Type | Purpose |
| ---- | ------- |
| `SecurityScoreScope` enum (`ORGANIZATION`, `WEBSITE`, `ENVIRONMENT`) | Scope of a stored snapshot. |
| `SecurityScoreCategoryKey` enum (`WEBSITE_PROTECTION`, `API_SECURITY`, `CLOUD_COMPLIANCE`, `INCIDENT_MANAGEMENT`) | The four scored categories. |
| `SecurityScoreStatus` enum (`AVAILABLE`, `INSUFFICIENT_DATA`) | Whether a category or overall score may be published. |
| `SecurityPosture` enum (`EXCELLENT`, `GOOD`, `NEEDS_IMPROVEMENT`, `AT_RISK`, `CRITICAL`) | Posture label derived from the score thresholds. |
| `SecurityScoreFactorStatus` enum (`PASS`, `FAIL`, `MISSING`, `STALE`, `NOT_CONNECTED`) | Evidence state of a control/factor. |
| `SecurityScoreRuleKind` enum (`CATEGORY_WEIGHT`, `POSTURE_THRESHOLD`, `MINIMUM_EVIDENCE`, `EVIDENCE_FRESHNESS`) | Configurable rule type. |
| `SecurityScoreRecommendationStatus` enum (`OPEN`, `IN_PROGRESS`, `RESOLVED`, `DISMISSED`) | Recommendation workflow state. |
| `SecurityScoreTrigger` enum (`REQUEST`, `MANUAL`, `SCHEDULED`, `SOURCE_CHANGE`) | Why a snapshot was calculated. |
| `security_score_snapshots` | One row per calculation: organization, optional website/environment, scope, status, score, posture, coverage, weights, scoring version, trigger, evidence refs, reasons, calculated timestamp. |
| `security_score_categories` | Per-snapshot category row: weight, connected flag, score, coverage, pass/fail/missing/stale counts, control JSON, deductions JSON, evidence summary. |
| `security_score_factors` | Every control or deduction with points, severity, reason, affected asset, evidence source and timestamp. |
| `security_scoring_rules` | Per-organization configuration: category weights, posture thresholds, minimum coverage and evidence freshness. |
| `security_score_recommendations` | Advisory recommendations derived from deductions: title, severity, asset, reason, action, owner, status and optional calculable improvement. |

All tables carry `organizationId`, enforce row-level security and cascade on organization delete.
Snapshot rows additionally carry `websiteId`, `environment`, `scoringVersion` and the stored
`evidence`/`reasons` JSON so a historical score remains explainable after rules change.

## Permissions and access

| Permission | OWNER | ADMIN | ANALYST | OPERATOR | VIEWER | BILLING |
| ---------- | :---: | :---: | :-----: | :------: | :----: | :-----: |
| `security_health:read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `security_health:evidence` | ✓ | ✓ | ✓ | ✓ | — | — |
| `security_health:configure` | ✓ | ✓ | — | — | — | — |

- Executives/summary readers see scores, category bars and recommendations.
- Evidence detail (raw factor metadata) is returned only with `security_health:evidence`; callers
  without it still receive scores, categories and reasons, but `metadata` is `null`.
- Only owners/admins can change weights, thresholds, minimum coverage or freshness; every change
  writes a `security_health.config.update` audit entry.
- No secrets, tokens or raw logs are exposed to any role. Evidence references are column/relation
  names (for example `websites.trafficVerifiedAt`), not raw data.

## Scoring methodology (`1.0.0`)

### Category weights

Default weights are Website Protection 35%, API Security 30%, Cloud Compliance 20%, Incident
Management 15% (sum 100). Weights are stored in `security_scoring_rules` and validated on update:
each weight must be an integer 0–100 and the total must be exactly 100.

### Weight redistribution

When a category is **not connected** (no evidence of that kind exists in scope), it is excluded and
its weight is redistributed proportionally across connected categories:

```
effectiveWeight(c) = weight(c) / Σ weight(connected) × 100
```

The response reports both `totalWeight` (always 100) and `connectedWeight` (the sum of raw weights
for connected categories), and lists a reason for each excluded category. A missing category is
therefore never scored as 0 (which would falsely punish an organization that has simply not
adopted that module).

### Overall score and posture

```
overall = Σ (categoryScore(c) × effectiveWeight(c)) / 100
```

Posture is derived from the configurable thresholds (defaults shown):

| Score | Posture |
| ----- | ------- |
| 90–100 | Excellent |
| 75–89 | Good |
| 60–74 | Needs Improvement |
| 40–59 | At Risk |
| 0–39 | Critical |

### Coverage gate

Coverage is a weighted average of each connected category's coverage, using the same effective
weights. If `coverage < minimumCoverage` (default 50%), the overall score and posture are withheld
and the API returns `status: INSUFFICIENT_DATA`, `score: null`, `available: false`, plus a reason
explaining the shortfall. A category's own score remains visible so analysts can see which evidence
is thin.

### Freshness

Default evidence freshness is 30 days. Stale telemetry is not credited as current evidence:

- API endpoint sightings older than the freshness window do not count toward API coverage.
- API findings last seen outside the window are not penalised as current issues.
- Compliance evidence older than the window is `STALE` and does not count toward coverage.
- Cloud integration syncs older than the window are stale.
- TLS certificates expiring within 30 days are warned about and treated as unhealthy.

## Category rules

### Website Protection (35)

Per website, four equally weighted controls (`25` points each, split evenly across websites):

| Control | Passes when |
| ------- | ----------- |
| Verified gateway protection | `proxyStatus = routing` **and** `trafficVerifiedAt` is set |
| WAF coverage | An enabled assignment whose policy has `wafEnabled` is attached |
| TLS certificate health | Certificate `status = ACTIVE`, not expired, and not expiring within 30 days |
| Policy enforcement | Effective assignment mode is `ENFORCE` |

Coverage = (websites with a certificate + gateway-verified websites) / (2 × websites). A website
without gateway verification or certificate contributes `MISSING`; an assigned-but-monitor policy
or bypassed gateway contributes `FAIL`. Production sites carry higher severity deductions than
non-production sites.

### API Security (30)

| Control | Points | Passes when |
| ------- | :----: | ----------- |
| API inventory coverage | 25 | Every endpoint is linked to an imported specification |
| Authentication controls | 25 | Every endpoint has `authRequired` |
| Schema validation | 25 | API policy enforces schema validation and each endpoint's schema is `VALID` |
| Rate-limit coverage | 25 | Every endpoint/route has a recorded limit or the policy enforces request limits |

Coverage = endpoints with fresh `lastSeenAt` / all endpoints. Unresolved API findings are
deduplicated by `dedupeKey` (so a re-reported issue is penalised once) and weighted by severity.
`INSUFFICIENT_DATA` when there is neither an endpoint inventory nor an API policy.

### Cloud Compliance (20)

Only scored when a cloud provider integration exists and is not `NOT_CONNECTED`. Controls:

| Control | Points | Passes when |
| ------- | :----: | ----------- |
| Mapped compliance controls | 25 | Every mapped control has an assessment (not `NOT_ASSESSED`) |
| Control pass rate | 35 | All assessed controls are `COMPLIANT` (partial counts 0.5) |
| Evidence freshness | 25 | Every assessed control has evidence within the freshness window |
| Cloud integration sync | 15 | The integration synced within the freshness window |

Cloud compliance is organization-scoped. For website or environment scopes it is excluded and its
weight redistributed, because cloud integrations and compliance controls are not per-website.
Coverage = assessed controls with fresh evidence / all mapped controls. Unassessed controls are
deducted only once (via mapping) and are not penalised again by the freshness control.

### Incident Management (15)

| Control | Points | Passes when |
| ------- | :----: | ----------- |
| Monitoring evidence | 20 | Every in-scope website has verified traffic or recent telemetry |
| Incident ownership | 20 | Every unresolved incident has an assignee (or there are none) |
| Triage timeliness | 20 | Unresolved incidents are contained within 4h (critical), 24h (high) or 72h |
| Remediation progress | 20 | The unresolved share of recent incidents is below 50% |
| Unresolved severity load | 20 | No unresolved incidents (critical 3, high 2, medium 1, low 0.5, capped at 20) |

Coverage = monitored websites / websites (or 100% when incidents exist but no websites are in
scope). A lack of detected attacks is never treated as proof of security; missing monitoring
evidence is a deduction.

## Explanation and recommendations

Every deduction/factor exposes:

- current category score and passed/failed/missing/stale control counts;
- points deducted and a human-readable reason;
- affected asset type, ID and name, with a `href` to the existing detail page (website security,
  incident, API Security, Compliance Overview, Integrations);
- evidence source (column/relation) and the evidence timestamp;
- a recommended action with an owning team.

Recommendations are deterministic, derived from deductions (never AI/LLM generated). They include
title, severity, asset, reason, action, owner, status (`OPEN`) and — only when the overall score is
available — an estimated improvement equal to `pointsDeducted × effectiveWeight / 100`. No
recommendation changes production configuration automatically.

## API endpoints

All routes are under `/api/organizations/:orgId/security-health` and require a session cookie plus
the `security_health:*` permissions shown above. Mutations additionally require the CSRF header.

```bash
GET   /overview?websiteId=…|environment=…
GET   /categories?websiteId=…|environment=…
GET   /history?days=30 | from=…&to=… (max 365 days)
GET   /factors?category=…&websiteId=…|environment=…
GET   /recommendations?limit=20
GET   /config
PATCH /config
POST  /recalculate
```

- `overview` returns score, posture, coverage, minimum coverage, weights, previous snapshot delta,
  category breakdown, top recommendations and methodology (formula, weights, thresholds,
  freshness, version, limitations).
- `categories` returns the full category breakdown including controls and deductions.
- `factors` returns paginated-style detail for every factor; `metadata` is redacted for roles
  without `security_health:evidence`.
- `history` returns snapshots and per-change deltas/reasons over 7/30/90 days or a custom window.
- `config` exposes and updates weights, thresholds, minimum coverage and freshness. Invalid values
  (for example weights that do not total 100) return `400` and are audited when accepted.

## Persistence and recalculation

- A snapshot is persisted when none exists, when the previous snapshot is older than 30 seconds, or
  when source data is newer than the last snapshot. Repeated dashboard polling therefore reuses the
  latest snapshot instead of writing a row per request.
- Snapshots are also recalculated manually (`POST /recalculate`) and by a scheduler
  (`SECURITY_HEALTH_REFRESH_ENABLED`, default true; `SECURITY_HEALTH_REFRESH_SECONDS`, default six
  hours). Scheduled refreshes keep freshness, certificate expiry and aging incidents current even
  when nobody opens the dashboard.
- History deltas compare stored `score` values and cite the stored reasons; null scores break the
  chain rather than inventing a change.
- Each snapshot records `scoringVersion`; changing the methodology must bump the version.

## Dashboard

New route `/security-health`, gated by `security_health:read` and listed under the Monitor nav
group:

- circular score gauge with posture label, previous-snapshot delta and last-calculated timestamp;
- evidence-coverage indicator (separate from the score) and minimum-coverage explanation;
- category bars/breakdown with click-through to deductions and affected assets;
- history chart over 7/30/90/custom days;
- organization/website/environment filters;
- honest `Insufficient Data` state when coverage fails or no category is connected.

The Executive Overview (`/executive`) also shows a compact `SecurityHealthSummary` card that links
to the full page and respects the same website/environment scope.

## Security and correctness controls

- Organization isolation comes from the scoped transaction, PostgreSQL RLS and an explicit
  organization filter on every snapshot query.
- RBAC is enforced by the existing permission guard; executives see summaries, analysts see
  evidence, and only admins change configuration.
- Config changes are audited. History and factor responses never include secrets, session data or
  raw logs.
- Categories are scoped correctly: cloud compliance is excluded for website/environment scopes;
  staging and production never share evidence.
- Duplicate findings are deduplicated by `dedupeKey`; findings and incidents are not double-counted
  across controls (`CERTIFICATE_WARNING_DAYS`, severity-load caps and single-pass deductions).
- No production configuration is changed by scoring or recommendations.

## Verification

`apps/control-api/test/phase15.integration.spec.ts` (18 tests) covers:

- pure scoring: weighted average and weight redistribution, posture boundaries, coverage gate,
  freshness/stale telemetry, finding deduplication, critical vs high severity, cloud exclusion,
  incident ownership/triage;
- HTTP: Insufficient Data, score/categories/methodology, tenant isolation, website/environment
  filtering, deductions, recommendations, history snapshots/deltas, recalculation after source
  change, analyst read-only vs config `403`, unauthenticated `401`, owner config update,
  validation and audit.

Full suites: 19 control-api suites / 206 tests and 3 dashboard suites / 8 tests pass; `npm run build`
passes.

## Limitations

- **NO-GO for production.** The score is verified at build and local-integration-test level only;
  no public deployment, real cloud provider, external TLS domain or live gateway WAF E2E was
  available.
- Cloud compliance requires a connected cloud integration to be scored at all. Without one it is
  excluded rather than failed; this is intentional but means cloud posture is not measured.
- Website/environment scopes exclude cloud compliance because integrations and controls are
  organization-scoped. Their scores are therefore based on three categories.
- TLS certificates and compliance evidence are locally simulated records, not live provider
  attestations. Compliance status is self-recorded evidence tracking, not a certification.
- Historical snapshots are retained only as written; no compaction/retention policy or external
  long-term store is implemented.
- The scheduler is an in-process interval with `unref()`, not a durable distributed job queue. In a
  multi-instance deployment each instance would calculate; no leader election is implemented.
- Estimated improvement is a linear projection from a single deduction and does not model
  interactions between fixes.
- Recommendations are deterministic templates; no owner directory lookup or ticketing integration
  is performed.
