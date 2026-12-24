# Phase 16 — Enterprise Incident Management

Phase 16 turns the existing ShieldX incident record into a complete investigation and
resolution workflow: detection → assignment → investigation → resolution → closure →
post-incident reporting. It is **additive**. It extends the existing `Incident`,
`IncidentEvent`, `Notification`, `Integration`, `SecurityEvent`, AI Analyst and audit
infrastructure rather than creating a second incident module.

> **Honest status.** The workflow, data model, RBAC, SLA math, evidence storage and report
> lifecycle are implemented and tested locally. Evidence scanning and outbound notification
> delivery are **simulated** because no malware scanner, object store, email/Slack/Teams
> provider or webhook target is configured in this environment. The SLA sweep is an
> in-process interval, not a durable or distributed job queue. Nothing here is a production
> readiness claim. See [Feature status](#feature-status) for the per-capability breakdown.

---

## 1. Lifecycle

Incidents have a separate **severity** (Critical / High / Medium / Low / Informational) and
**priority** (P1–P4). Both are editable, and every severity or priority change requires a
reason and is written to the audit log.

```
New (OPEN) ──▶ Acknowledged ──▶ Investigating ◀──▶ Contained
     │              │                │                │
     └──────────────┴────────────────┴────────────────┴──▶ Resolved ──▶ Closed
                                                          │             │
                                                          ▼             ▼
                                                     Reopened ◀─────────┘
     └──────────▶ False Positive ──▶ Closed / Reopened
```

- `OPEN` is rendered as **New** in the UI. The enum value was kept so existing records,
  dashboards and event-processor paths keep working.
- Transitions are validated by the backend against the same map for every caller. The
  dashboard only hides actions it knows are invalid; it is not the source of truth.
- `OPEN → RESOLVED` is retained so incidents created by the event processor can be resolved
  directly; the UI prefers the explicit intermediate states.
- **Resolution** requires a written summary, the responsible analyst, and records actions
  taken, optional root cause and remaining risks. Resolved and closed incidents cannot be
  edited until reopened.
- **Closing** and **reopening** require their own permissions and a reason. Reopening restores
  the active SLA clock (see §5).
- **False positive** requires a reason and moves the incident out of the active queue without
  deleting it. It can still be closed or reopened later.

### Identity, duplicates, links and merges

- Every incident has a unique, human-readable `incidentNumber` (`INC-000124`) allocated from
  the `incident_counters` table, per organization, inside the same transaction as the incident
  insert. Both the control API and the event processor use the same counter.
- Detection-time duplicates are rejected by a mandatory-ish dedupe path: callers may pass
  `dedupKey` / `correlationKey`, and a matching active incident returns the existing record
  instead of creating a second one.
- **Link** creates reciprocal `LINK` relation rows and keeps both incidents independent.
- **Merge** marks the source `mergedIntoId`, closes it with a system status history entry and
  preserves its events, timeline, notes and evidence. The target's `mergedFrom` relation lists
  the absorbed incidents.

---

## 2. Roles and permissions

Incident permissions are granular and checked on every route and every service entry point.
Organization isolation is enforced by the request-scoped organization and by PostgreSQL RLS.

| Permission | Meaning |
| --- | --- |
| `incident:read` | List and read incidents, timeline, notes, evidence metadata, tasks, reports |
| `incident:write` | Create/update incidents, notes, tasks, link/merge relations, link events, status changes |
| `incident:assign` | Assign or reassign the primary owner, collaborators and teams |
| `incident:resolve` | Record a resolution with the required fields |
| `incident:close` | Close an incident, delete an incident without investigation history, finalize a post-incident report and purge retained evidence |
| `incident:reopen` | Reopen a resolved, closed or false-positive incident |
| `incident:merge` | Merge one incident into another (also requires `incident:close`) |
| `incident:evidence` | Upload, link and download evidence |
| `incident:report` | Generate, review, approve and export reports |
| `incident:sla:configure` | Change per-priority SLA targets |
| `incident:team:manage` | Create, edit and delete incident teams |
| `incident:notification:manage` | Retry failed notification deliveries |

Role mapping (subset relevant to incidents):

| Role | Incident capabilities |
| --- | --- |
| Owner / Organization Admin | All |
| Security Manager | All |
| Security Analyst | Read/write, assign, resolve, merge, evidence, report — no close/reopen/SLA/team/notification admin |
| Security Operator | Read/write, resolve, evidence |
| Read-only Viewer | Read only |
| Executive | Read only |

Roles added in this phase: `SECURITY_MANAGER` and `EXECUTIVE`. Existing `SECURITY_ANALYST`,
`SECURITY_OPERATOR`, `READ_ONLY_VIEWER`, `OWNER`, `ADMIN` and `BILLING_MANAGER` are unchanged
apart from receiving the new incident permissions where appropriate.

---

## 3. Data model

All tables are organization-scoped, carry `organizationId` foreign keys and are covered by RLS.

| Table | Purpose |
| --- | --- |
| `security_incidents` | The incident record: identity, severity, priority, status, SLA timestamps, merge/close fields |
| `incident_assignments` | Primary owner, collaborators and team assignments with who assigned whom and when |
| `incident_events` | Security events linked to the incident (existing table, now explicitly linked) |
| `incident_notes` | Investigation notes, editable by their author or an admin |
| `incident_evidence` | Evidence metadata + private storage key, checksum, scan status, retention |
| `incident_timeline` | Append-only, hash-chained activity log |
| `incident_tasks` | Remediation tasks with owner, priority, due date, status and completion evidence |
| `incident_status_history` | Every status change with actor, reason, from/to and timestamp |
| `incident_sla_policies` | Per-organization, per-priority acknowledgement and resolution targets |
| `incident_reports` | Post-incident report content and review/approval/finalization state |
| `incident_notifications` | One row per channel delivery attempt, with payload, status, retries and errors |
| `incident_teams` | Reusable teams for assignment |
| `incident_relations` | Link and merge relationships between incidents |
| `incident_counters` | Per-organization sequence for `INC-XXXXXX` numbers |

`mergedIntoId` and `mergedFrom` are relations on the incident model. The
`incident_timeline` table has a PostgreSQL trigger (`incident_timeline_append_only`) that
rejects `UPDATE` and `DELETE`, in addition to the service-level guard.

---

## 4. API surface

All routes live under the existing organization convention:
`/api/organizations/:orgId/incidents`.

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/` | `incident:read` |
| POST | `/` | `incident:write` |
| GET | `/:incidentId` | `incident:read` |
| PATCH | `/:incidentId` | `incident:write` |
| DELETE | `/:incidentId` | `incident:close` (rejected once investigation history exists) |
| PATCH | `/:incidentId/severity` | `incident:write` (reason required) |
| PATCH | `/:incidentId/priority` | `incident:write` (reason required) |
| PATCH | `/:incidentId/status` | `incident:write` (resolve/close/reopen permissions additionally enforced) |
| POST | `/:incidentId/assign` | `incident:assign` |
| GET | `/:incidentId/assignments` | `incident:read` |
| GET/POST | `/:incidentId/notes`, `/:incidentId/notes/:noteId` | read / write |
| GET | `/:incidentId/evidence` | `incident:read` |
| POST | `/:incidentId/evidence` | `incident:evidence` |
| POST | `/:incidentId/evidence/:evidenceId/link` | `incident:evidence` |
| GET | `/:incidentId/evidence/:evidenceId/content` | `incident:evidence` + signed token |
| DELETE | `/:incidentId/evidence/:evidenceId` | `incident:evidence` |
| POST | `evidence/purge` | `incident:close` (retention expiry) |
| GET/POST/PATCH/DELETE | `/:incidentId/tasks`, `/:incidentId/tasks/:taskId` | read / write |
| GET | `/:incidentId/timeline` | `incident:read` |
| GET | `/:incidentId/events` | `incident:read` |
| POST | `/:incidentId/events`, `/:incidentId/events/link`, DELETE `.../link/:linkId` | `incident:write` |
| POST | `/:incidentId/relations`, DELETE `/:incidentId/relations/:relationId` | `incident:write`; MERGE also requires `incident:merge` + `incident:close` |
| POST | `/:incidentId/reports` | `incident:report` |
| GET | `reports`, `reports/:reportId` | `incident:read` |
| PATCH | `reports/:reportId/decision` | `incident:report` |
| GET | `reports/:reportId/export?format=pdf\|csv` | `incident:report` |
| GET | `notifications` | `incident:read` |
| POST | `notifications/retry` | `incident:notification:manage` |
| GET/PATCH | `sla-policies` | read / `incident:sla:configure` |
| GET/POST/PATCH/DELETE | `teams`, `teams/:teamId` | read / `incident:team:manage` |
| GET | `analytics` | `incident:read` |

Errors use the platform shape `{ error: { code, message, details?, requestId } }`. Schema
validation failures return HTTP 422; business-rule failures return HTTP 400/403/409.

---

## 5. SLA rules

Targets are configured per organization and priority. The defaults are fallbacks, not hard
requirements:

| Priority | Acknowledge | Resolve |
| --- | --- | --- |
| P1 | 15 minutes | 4 hours |
| P2 | 30 minutes | 8 hours |
| P3 | 4 hours | 24 hours |
| P4 | 24 hours | 72 hours |

The clock is **detection-based**:

- `detectedAt` is the origin. Acknowledgement is measured once, the first time the incident
  leaves New, and is never reset by later status changes.
- Resolution is measured from detection to `resolvedAt`, minus time spent paused.
- **Paused time** accumulates while the incident is resolved or after a reopen. Reopening
  extends the resolution due time by exactly the time spent resolved, so a reopen does not
  penalise the responder for time the incident was already closed.
- **Reassignment never resets the clock or the acknowledgement measurement.**
- Disabling a priority removes its clock and breach reporting without deleting configuration.
- The incident response exposes `elapsedMs`, `timeToAcknowledgeMs`, `timeToResolveMs`,
  `acknowledgementRemainingMs`, `resolutionRemainingMs`, `pausedMs`, breach booleans and a
  derived `state` (`ON_TRACK`, `AT_RISK`, `BREACHED`, `MET`).

### Approaching and breach notifications

An in-process sweep (`IncidentSlaScheduler`, `sweepSla`) runs every 60 seconds by default,
enumerating organizations and evaluating active incidents. It emits:

- **Approaching acknowledgement** when the remaining time is under
  `max(5 minutes, 20% of the ack target)`.
- **Approaching resolution** when the remaining time is under
  `max(30 minutes, 10% of the resolve target)`.
- **Breach** for acknowledgement and resolution, persisting `slaAckBreachedAt` /
  `slaResolveBreachedAt` so a breach is only handled once even if the sweep restarts.

Two environment variables tune it: `INCIDENT_SLA_SWEEP_SECONDS` (default 60, minimum 30) and
`INCIDENT_SLA_SWEEP_ENABLED` (default `true`). Because it is an interval inside the API
process, it is not durable or distributed — a restart simply resumes on the next tick, and
persisted breach timestamps plus notification dedupe keys make the sweep idempotent.

---

## 6. Investigation workspace

The incident detail page exposes the tabs the workflow needs:

- **Overview** — identity, severity/priority, status, SLA cards, owner/team, resolution record.
- **Investigation** — linked security events, notes, assignment history and AI analysis.
- **Evidence** — upload, signed download, scan status and retention.
- **Timeline** — the append-only activity log with hash-chain integrity status.
- **Tasks** — remediation tasks with owner, due date and completion evidence.
- **Report** — generate, review, approve, finalize and export the post-incident report.

Related security events can be linked and unlinked. Evidence files are uploaded to a private
directory, hashed, scanned (locally simulated) and only then made available.

---

## 7. Evidence handling

- Storage is a private local directory: `INCIDENT_EVIDENCE_DIR` or `.incident-evidence`
  under the service root, created with owner-only permissions.
- Content is validated by MIME type **and** extension. Active content (`.exe`, `.dll`, `.sh`,
  `.js`, `.html`, `.svg`, `.php`, archives containing executables, …) is always rejected.
- Maximum file size is **10 MB**. Files over the limit are rejected before they touch disk.
- A SHA-256 checksum is stored and returned in metadata.
- A deterministic local scan looks for embedded secrets and active content; it is explicitly
  **simulated** and is not a substitute for a real malware scanner. Results are recorded as
  `AVAILABLE`, `QUARANTINED` or `REJECTED`.
- Downloads require a short-lived HMAC-signed link (300 seconds) generated by the API. The
  storage path is never exposed to the client; the signed link is bound to the evidence id and
  expiry.
- Evidence is organization- and permission-restricted. Uploader, timestamp, content type, size,
  checksum, scan status and retention are stored.
- Retention defaults to 365 days (configurable per upload). `POST /evidence/purge` removes
  expired files and writes an audit/timeline entry.

---

## 8. Timeline integrity

- `incident_timeline` is append-only. The service refuses updates and deletes; a PostgreSQL
  trigger rejects them even if the service is bypassed.
- Entries are hash-chained: each row hashes the canonical serialized payload plus the previous
  entry's hash, using a stable serializer so JSON key ordering cannot break verification.
- Per-incident advisory locks serialize concurrent writers so the chain cannot fork.
- Automatic entries are written for creation, assignment/reassignment, status changes,
  severity/priority changes, evidence uploads/purges, task changes, links/merges and report
  milestones. Notes and investigator actions add explicit entries.

---

## 9. Remediation tasks

- Fields: title, description, owner, priority, due date, status (`PENDING`, `IN_PROGRESS`,
  `COMPLETED`, `BLOCKED`) and optional completion evidence.
- Tasks are **records only**. ShieldX never auto-executes a production change from a task or an
  AI recommendation.
- Completing a task records the completion evidence and the actor; the timeline records the
  transition.

---

## 10. Post-incident reports

- Reports may only be generated for `RESOLVED`, `CLOSED` or `FALSE_POSITIVE` incidents.
- Required sections: executive summary, incident overview, root cause (when known), resolution
  summary, actions taken, remaining risks, lessons learned, preventive recommendations,
  follow-up tasks, evidence manifest and remediation tasks.
- Lifecycle: `DRAFT → IN_REVIEW → APPROVED → FINALIZED`. Finalized reports are immutable.
- Only `incident:close` may finalize. Review and approval capture the actor and timestamp.
- The approver must be a different user from the reviewer; self-approval is rejected.
- Export is available as **PDF** (generated server-side) and **CSV** (one row per section or
  list item). Exports use the report content as stored; they do not re-query live incident
  state.

---

## 11. AI Analyst integration

The existing AI Analyst is reused; no second AI pipeline was added.

- `POST /api/organizations/:orgId/ai/analyses/incident` produces summaries, event
  correlation, root-cause hypotheses, impact assessment, investigation steps, remediation
  suggestions and a draft report narrative for a given incident and time window.
- Every suggestion cites the evidence it was derived from (event IDs, evidence IDs, notes).
- Confirmed facts and hypotheses are separated in the response and in the UI, so an analyst
  can tell what the data shows from what the model guesses.
- The AI cannot change incident state, close an incident, assign owners or execute
  remediation. Those remain human, permissioned actions.

---

## 12. Notifications

- Channels: Email, Slack, Teams and generic webhooks, reusing the existing `Integration`
  configuration.
- Triggers: new critical incident, assignment, severity change, SLA breach (and approaching),
  resolution, reopening.
- Delivery is recorded per channel in `incident_notifications` with status, attempt count,
  last error and the payload.
- **Delivery is simulated.** Because no real provider credentials are configured, a healthy
  integration is treated as a successful simulated send. `payload.simulated = true` and the
  stored integration target make that explicit; nothing is claimed to have left the server.
- Retries are capped at three attempts and can be triggered by an authorized operator via
  `POST /notifications/retry`. Only `FAILED`/`SKIPPED` attempts below the cap are retried.
- Notification listings redact the delivery target and payload for members without
  `incident:notification:manage`, since they can contain webhook URLs or credentials.
- Deduplication is per incident and per event (and per action for assignment/severity/SLA),
  enforced by a unique dedupe key, so a retry loop or a double-submit does not spam a channel.
- In-app notifications are created for assignments and new critical incidents, alongside the
  external-simulated delivery records.

---

## 13. Integrations with existing modules

- **Security Events** — incidents link to stored security events; the detail page shows linked
  events and the event processor's dedupe path prevents duplicate incidents for the same
  detection.
- **WAF / API Security / Bot Detection** — their detections flow through the existing event
  pipeline into incidents; no duplicate detection path was added.
- **Threat Intelligence** — enrichment shown on linked events is reused.
- **Security Health Score** — active incident counts and aging feed the existing health score.
  Active statuses were expanded to include `ACKNOWLEDGED` and `REOPENED`.
- **Executive Dashboard** — incident summaries, MTTA/MTTR and severity breakdown read from the
  same incident data. No metric is hardcoded.
- **AI Analyst** — see §11.
- **Audit logs** — creation, severity/priority changes, transitions, assignment, evidence
  purge, SLA configuration, report decisions and merge/link operations are audited.

---

## Feature status

| Capability | Status | Notes |
| --- | --- | --- |
| Incident CRUD, unique `INC-` numbers, dedupe | Implemented | Counter + dedupe keys; tested |
| Lifecycle transitions and resolution fields | Implemented | Backend-validated; tested |
| Severity / priority change with reason + audit | Implemented | Tested |
| Assignment, reassignment, history, teams | Implemented | Notifications on assignment |
| Investigation workspace (events, notes, timeline, tasks, evidence, report) | Implemented | Dashboard tabs |
| Evidence upload, validation, checksum, signed links, retention | Implemented | Private local storage |
| Evidence malware scanning | **Simulated** | Deterministic local content checks only |
| Append-only, hash-chained timeline | Implemented | Service guard + DB trigger; tested |
| Per-priority SLA policies and SLA view | Implemented | Configurable; tested |
| Approaching / breach sweep and notifications | Implemented (in-process) | Idempotent; tested |
| Remediation tasks | Implemented | Records only, no auto-execution |
| AI summarization / hypotheses / draft report | Integrated | Reuses AI Analyst; human-gated |
| Post-incident reports + review/approval | Implemented | PDF/CSV export; tested |
| Notification dispatch and retries | **Simulated** | Delivery recorded, no external provider |
| Email / Slack / Teams / webhook delivery | **Pending** | Requires configured providers |
| Distributed / durable SLA scheduler | **Pending** | In-process interval only |
| Object storage / external evidence backend | **Pending** | Local private directory only |
| Link / merge with history preservation | Implemented | Tested |
| Organization isolation and RBAC | Implemented | RLS + permission checks; tested |

---

## Known limitations

- **Evidence scanning is simulated.** It detects obvious embedded secrets and blocks active
  file types, but it is not antivirus, sandboxing or a real malware scanner.
- **Notification delivery is simulated.** Rows record intended delivery and retry behaviour;
  no message leaves the host without a configured provider. `payload.simulated` marks this.
- **The SLA sweep is in-process.** Multiple API replicas would each sweep; the unique dedupe
  keys make that safe but not free. A durable scheduler is future work.
- **Evidence storage is local.** Multi-replica deployments need shared storage or object
  storage, and local files are not encrypted at rest beyond filesystem permissions.
- **The link/merge dialog requires the related incident UUID.** There is no incident picker
  endpoint yet, so operators paste an ID.
- **Report exports render stored content.** They do not re-query live incident data, so a
  report reflects the moment it was generated.
- **No public deployment.** All verification is local; there is no TLS/domain/hosted
  environment in this repository.

---

## Testing

`apps/control-api/test/phase16.integration.spec.ts` (17 tests) covers:

- sequential unique incident numbers and SLA targets
- dedupe of repeated detections
- assignment, reassignment and assignment history
- severity/priority reasons and audit entries
- backend-validated transitions and resolution fields
- organization isolation
- role-based permissions
- private evidence storage and signed-link access
- append-only, hash-chain-verified timeline
- configurable SLA policies and validation
- SLA approaching/breach sweep, dedupe and persisted breach timestamps
- post-incident report generation, review, approval and export
- notification tracking and retries
- reopening with reason and SLA extension
- linking and merging with preserved history
- remediation tasks with completion evidence
- analytics consistent with stored incidents

Run it with:

```bash
npx jest --config apps/control-api/jest.config.cjs --runInBand \
  apps/control-api/test/phase16.integration.spec.ts
```

---

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `INCIDENT_EVIDENCE_DIR` | `.incident-evidence` | Private evidence storage directory |
| `INCIDENT_EVIDENCE_SIGNING_SECRET` | `AUTH_MFA_ENCRYPTION_KEY` or `DATABASE_URL` | HMAC key for evidence download links |
| `INCIDENT_SLA_SWEEP_ENABLED` | `true` | Enable the in-process SLA sweep |
| `INCIDENT_SLA_SWEEP_SECONDS` | `60` | Sweep interval (minimum 30) |

Migrate with the standard Prisma flow. The migration
`20261223180000_phase16_incident_management` backfills `INC-` numbers, installs RLS policies,
adds the append-only timeline trigger and seeds teams, permissions and default SLA policies.
