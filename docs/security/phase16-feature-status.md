# Phase 16 feature status

Legend:

- **Implemented** — built and verified by automated tests in this repository.
- **Simulated** — works against local/simulated data, not a real external provider.
- **Integrated** — wired to an existing module or runtime path and exercised end to end locally.
- **Pending** — not built in this phase.

| Area | Status | Notes |
| ---- | ------ | ----- |
| Incident lifecycle | Implemented | New/Open, Acknowledged, Investigating, Contained, Resolved, Closed, Reopened, False Positive; backend-validated map. |
| Unique incident numbers | Implemented | `INC-000124` from `incident_counters`, per organization; control API and event processor share it. |
| Duplicate prevention | Implemented | Dedupe/correlation keys; repeated detections return the active incident. |
| Severity vs priority | Implemented | Separate enums and fields; P1–P4 priority. |
| Severity/priority change with reason + audit | Implemented | Mandatory reason; audited; tested. |
| Resolution requirements | Implemented | Summary, responsible analyst, actions taken, optional root cause, remaining risks. |
| Close/reopen authorization | Implemented | `incident:close` / `incident:reopen` with reasons; reopen extends resolution target. |
| Assignment and reassignment | Implemented | Primary owner, collaborators and teams; assignment history; notifications; org-scoped. |
| Investigation workspace | Implemented | Overview, affected assets, related events, notes, evidence, timeline, team, tasks, resolution, report. |
| Evidence upload and metadata | Implemented | Type/size validation, SHA-256 checksum, uploader, timestamp, retention. |
| Evidence private storage | Implemented | Local private directory (`INCIDENT_EVIDENCE_DIR`); no path exposure. |
| Evidence scanning | Simulated | Deterministic local content checks, not real antivirus/sandboxing. |
| Evidence signed links | Implemented | Short-lived (300s) HMAC links; tested. |
| Evidence retention purge | Implemented | `POST /evidence/purge` (requires `incident:close`) removes expired files with timeline/audit entry. |
| Timeline append-only | Implemented | Service guard plus PostgreSQL trigger; updates/deletes rejected; tested. |
| Timeline hash chain | Implemented | Canonical serialization + previous-hash chaining; per-incident advisory lock. |
| SLA policies per priority | Implemented | Defaults P1 15m/4h, P2 30m/8h, P3 4h/24h, P4 24h/72h; configurable per org. |
| SLA elapsed/remaining/breach display | Implemented | SLA view on list and detail; paused/reopened/reassigned semantics documented. |
| SLA approaching/breach notifications | Implemented | Idempotent sweep; persisted breach timestamps; dedupe keys; tested. |
| SLA scheduler durability | Pending | In-process interval, not durable or distributed. |
| Remediation tasks | Implemented | Title, description, owner, priority, due date, status, completion evidence. |
| Automatic production remediation | Pending (intentionally not built) | Tasks never execute production changes. |
| AI summarization / correlation / hypotheses | Integrated | Reuses existing AI Analyst; evidence references; confirmed vs hypothesis separation. |
| AI autonomy | Pending (intentionally not built) | AI cannot change state, close, assign or execute remediation. |
| Post-incident reports | Implemented | Required sections; DRAFT→IN_REVIEW→APPROVED→FINALIZED; finalized immutable; approver must differ from reviewer. |
| Report export | Implemented | Server-generated PDF and CSV. |
| Notification channels | Simulated | Email/Slack/Teams/webhook records created against existing integrations; nothing leaves the host. |
| Notification retries and dedupe | Implemented | Capped retries; per-incident/per-event dedupe; delivery status tracked. |
| RBAC and organization isolation | Implemented | Granular `incident:*` permissions, RLS, tenant and role tests. |
| Integrations | Integrated | Security Events, WAF, API Security, Bot Detection, Threat Intelligence, Security Health, Executive Dashboard, AI Analyst, Audit Logs. |
| Dashboard pages | Implemented | Incidents list, detail workspace, reports, SLA settings; badges, charts, loading/empty/error states, confirmations. |
| Database migration | Implemented | `20261223180000_phase16_incident_management` applied locally. |
| Durable object storage / real scanner | Pending | Requires object store and malware scanner. |
| Real provider delivery | Pending | Requires configured email/Slack/Teams/webhook credentials. |
