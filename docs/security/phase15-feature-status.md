# Phase 15 feature status

Legend:

- **Implemented** — built and verified by automated tests in this repository.
- **Simulated** — works against local/simulated data, not a real external provider.
- **Integrated** — wired to an existing module or runtime path and exercised end to end locally.
- **Planned** — not built in this phase.

| Area | Status | Notes |
| ---- | ------ | ----- |
| Security Health Score (0–100) | Implemented | Overview, categories, factors, recommendations and history APIs plus `/security-health` dashboard page. |
| Score levels and configurable thresholds | Implemented | Excellent/Good/Needs Improvement/At Risk/Critical; per-organization `security_scoring_rules`; boundaries tested. |
| "Insufficient Data" instead of a fake score | Implemented | Coverage gate (default 50%) withholds overall score and posture; missing evidence never treated as passing. |
| Website Protection category (35) | Integrated | Reads websites, policies, assignments and SSL certificates; gateway, WAF, TLS and enforcement controls. |
| API Security category (30) | Integrated | Reads API endpoints, policies, route limits and findings; inventory, auth, schema and rate-limit controls. |
| Cloud Compliance category (20) | Integrated | Scored only when a cloud integration is connected; mapped controls, pass rate, evidence freshness, sync. Excluded for website/environment scopes. |
| Incident Management category (15) | Integrated | Monitoring, ownership, triage timeliness, remediation progress and severity load from stored incidents. |
| Weighted average with weight redistribution | Implemented | Effective weights computed from connected categories; missing categories excluded, never scored 0. |
| Finding deduplication and severity weighting | Implemented | Dedupe by `dedupeKey`; severity-aware points; critical > high. |
| Coverage reported separately from health | Implemented | Weighted coverage, minimum-coverage explanation and per-category coverage. |
| Score explanation per category | Implemented | Passed/failed/missing/stale controls, deductions with points and reason, asset, evidence source/time, action. |
| Links from findings to detail pages | Implemented | Website security, incident, API Security, Compliance Overview, Integrations; organization fallback. |
| Recommendations | Implemented | Deterministic title/severity/asset/reason/action/owner/status; estimated improvement only when calculable. |
| Automatic production remediation | Planned (intentionally not built) | Scoring and recommendations never change configuration. |
| History snapshots and comparisons | Implemented | `security_score_snapshots`; 7/30/90/custom windows, score deltas, category trends and reasons. |
| Recalculation triggers | Implemented | Request, manual recalculate, scheduled freshness refresh and source-change detection. |
| Scheduled refresh | Implemented | In-process interval (`SECURITY_HEALTH_REFRESH_SECONDS`, default 6h; can be disabled). Not a distributed job queue. |
| Backend entities | Implemented | `security_score_snapshots`, `security_score_categories`, `security_score_factors`, `security_scoring_rules`, `security_score_recommendations`. |
| APIs | Implemented | GET overview/categories/history/factors/recommendations/config; PATCH config; POST recalculate. |
| Organization isolation / RBAC | Implemented | Scoped transactions + RLS; `security_health:read|evidence|configure`; tenant and unauthorized access tested. |
| Executive summary visibility | Implemented | `SecurityHealthSummary` card on `/executive`; evidence metadata redacted without `security_health:evidence`. |
| Admin-only scoring configuration with audit | Implemented | `security_health:configure` (OWNER/ADMIN); `security_health.config.update` audit entry; validation tested. |
| Secrets/raw logs excluded from executive views | Implemented | Responses expose column/relation evidence references only. |
| Dashboard circular gauge, bars, history chart, filters | Implemented | Gauge, posture, previous delta, category bars, history chart, org/website/environment filters, last-calculated and coverage indicator. |
| Compute overall from actual categories/weights | Implemented | No hardcoded score; overall is the weighted sum of connected category scores. |
| Demo/sample data labeling | Implemented | Empty organizations show honest Insufficient Data; demo data is seeded explicitly. |
| Database migration | Implemented | `20261223160000_phase15_security_health` applied locally. |
| MySQL/SQLite or Prisma 7 migration | Planned | PostgreSQL only; Prisma 7 upgrade deferred. |
| Live cloud provider / public TLS verification | Planned | No credentials or public deployment; verified at build/test level only. |
| Durable distributed scheduler | Planned | Interval runs per process; no leader election. |
