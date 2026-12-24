# Phase 14 feature status

Legend:

- **Implemented** — built and verified by automated tests in this repository.
- **Simulated** — works against local/simulated data, not a real external provider.
- **Integrated** — wired to an existing module or runtime path and exercised end to end locally.
- **Planned** — not built in this phase.

| Area | Status | Notes |
| ---- | ------ | ----- |
| Executive Dashboard (separate from Security Team Dashboard) | Implemented | New `/executive/*` experience gated by `executive:read`; existing operational dashboard unchanged. |
| Dashboard access control (RBAC) | Implemented | Executive views are `executive:read` (OWNER/ADMIN); analyst gets 403; covered by Phase 14 test. |
| 8 executive KPI cards | Implemented | Security score, critical risks, active incidents, protected websites, API protection coverage, compliance posture, high-risk findings, policy compliance — each with detail/evidence/period. |
| Risk score with documented calculation | Implemented | Six weighted factors; unavailable weights redistributed; previous-period delta; evidence per factor. |
| "Insufficient Data" instead of a fake score | Implemented | Returns `available: false`, `score: null`, `dataCompleteness: 0` when no factor has data. |
| Business impact per incident | Implemented | Deterministic text from stored data; no asserted financial loss or data exposure. |
| Trend charts | Implemented | Risk, attacks, blocked/challenged/allowed, incidents by severity, coverage, resolution, high-risk findings. |
| Date filters + org/website scope | Implemented | `24h`/`7d`/`30d`/`90d`/custom via `days` or `rangeStart`/`rangeEnd`, plus `websiteId`/`environment`. |
| Compliance control tracking (ISO 27001 / SOC 2 / GDPR) | Implemented | `ComplianceControl` with status and evidence; framework initialize creates `NOT_ASSESSED` stubs. |
| Compliance guarantee / auto-certification | Planned (intentionally not built) | Recorded progress only; every response carries a non-certification note. |
| Incident summary and executive detail | Implemented | Severity, open/resolved, avg resolution, attention-needed, timeline and actions. |
| Prioritized recommendations | Implemented | Derived from stored gaps (unprotected sites, high-risk findings/incidents, compliance gaps, certificates); advisory only. |
| Automatic production remediation | Planned (intentionally not built) | Recommendations never change configuration automatically. |
| Executive reports (weekly/monthly/quarterly/posture/compliance/critical incident) | Implemented | Stored snapshots in `Report` with `executiveTemplate`; PDF + CSV download. |
| Report separation from security reports | Implemented | Security report list/detail/delete filter to `executiveTemplate: null`. |
| Tenant isolation | Implemented | PostgreSQL RLS plus scoped queries; cross-tenant reads return 403/404 in the Phase 14 test. |
| Audit logging for executive actions | Implemented | Executive report create/delete and compliance mutations write audit entries. |
| Efficient aggregation | Implemented | Counts and grouped queries; no full-table loads in the request path. |
| Pagination and filtering | Implemented | Incident, business-impact, control and report lists accept `limit`/`offset` and filters. |
| Rule-based recommendations (not AI/LLM generated) | Implemented | Deterministic derivation from stored records; labelled advisory. |
| LLM/AI-generated executive narrative | Planned | No model is invoked; `AI_ANALYSIS_ENABLED` does not affect executive text. |
| Historical compliance/config trend snapshot | Planned | Trend buckets use the current compliance/config snapshot; limitation is disclosed. |
| Live gateway / public deployment verification | Planned | No running target, TLS domain or cloud credentials; verified at build/test level only. |
| Demo/simulated data labeling | Implemented | Empty organizations show honest "Insufficient Data"; demo data is seeded explicitly. |
