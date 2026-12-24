# Phase 13 feature status

Legend:

- **Implemented** — built and verified by automated tests in this repository.
- **Simulated** — works against local/simulated data, not a real external provider.
- **Integrated** — wired to an existing module or runtime path and exercised end to end locally.
- **Planned** — not built in this phase.

| Area | Status | Notes |
| ---- | ------ | ----- |
| Organization management | Integrated | Existing Phase 3 organization, membership and RBAC reused; no duplicate org module. |
| Multi-domain websites | Implemented | Existing domain records plus per-website domain list and DNS TXT/CNAME verification. |
| Domain ownership verification | Implemented | Stored verification attempts with answer and failure reason (Phase 5, exposed per website in Phase 13). |
| SSL status display | Simulated | Certificate rows are locally generated (`simulated: true`, issuer contains `Simulated`); no public CA. |
| Website status set (Pending Verification, Verified, SSL Pending, Configuration Pending, Protected, Failed, Suspended) | Implemented | Derived from stored onboarding, certificate, traffic-verification and gateway routing fields. |
| Reusable policies across websites | Implemented | `PolicyAssignment` with per-website mode and overrides; one policy to many websites. |
| WAF / rate-limit / IP / bot / API protection config | Integrated | Phase 7–11 modules reused; assignments reference them rather than duplicating rules. |
| Monitor / Simulate / Enforce modes | Implemented | Policy mode or assignment override; production changes gated by approval. |
| Policy validation | Implemented | `POST /policies/:policyId/validate` and validation on promotion. |
| Policy versioning and rollback | Integrated | Existing append-only version history plus rollback route; assignment changes are version-linked. |
| Per-website monitoring | Implemented | `/websites/:websiteId/security` and `security-status` / `security-events` endpoints. |
| Dev / Staging / Production environments | Implemented | `Website.environment`; each environment is a separate website record. |
| Environment comparison | Implemented | `GET /environments/comparison` and the Environments dashboard page. |
| Production promotion approval | Implemented | Pending `PolicyApproval`; only `policy:approve` decides; self-approval restricted to `OWNER`. |
| Organization reports (CSV / PDF) | Implemented | Stored JSON snapshot, CSV download and dependency-free PDF download. |
| Scheduled / emailed reports | Planned | `SCHEDULED`/`GENERATING` statuses reserved; no background runner or mail transport. |
| Dashboard KPI cards and 9 sections | Implemented | Overview KPIs, protection breakdown, traffic, attack categories, incidents, websites, SSL, events, policy summary. |
| Charts, filters, detail pages | Implemented | Range/filter/severity controls and dedicated website security detail page. |
| Tenant isolation | Implemented | PostgreSQL RLS plus organization-scoped queries; covered by Phase 13 isolation test. |
| RBAC | Implemented | New keys wired into role mappings; analyst cannot approve; covered by `rbac.spec.ts`. |
| Input validation | Implemented | Zod DTOs on every new query and body, including scope/target consistency checks. |
| Pagination and filtering | Implemented | List endpoints accept `limit`/`offset` and scope filters. |
| Audit logging | Implemented | Assignment, promotion, approval and report mutations write audit entries. |
| Transaction-safe operations | Implemented | Approval apply and promotion run inside a single database transaction. |
| Encrypted origin secrets | Integrated | AES-256-GCM from Phase 5; credentials never returned, only `hasCredentials`. |
| No secret exposure | Implemented | New responses expose no origin credentials, tokens or keys. |
| Live gateway WAF end-to-end proxying | Planned | No Juice Shop / public target was running during Phase 13 verification. Protected means stored gateway verification, not a live pen test. |
| Cloud deployment / real TLS / HA | Planned | No AWS credentials or TLS domain available; no production readiness claim. |
