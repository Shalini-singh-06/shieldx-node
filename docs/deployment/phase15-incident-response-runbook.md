# Phase 15 — Incident Response Runbook

**Date:** 2026-12-21
**Applies to:** ShieldX control API, dashboard, gateway data plane, event processor/pipeline, AI
service, and the AWS production deployment.
**Status:** Procedures are written from the Phase 14/15 architecture and the Phase 15 findings.
None have been executed as a live incident. Commands that depend on AWS or on alerts that are not
yet wired are marked accordingly.

---

## 1. Severity model

| Sev | Definition | Examples | Response target |
| --- | --- | --- | --- |
| **SEV-1** | Confirmed or likely tenant-data compromise, full outage, or active exploitation of a critical exposure | Cross-tenant data leak; internal gateway endpoints abused (S-01); credential/secret leak; revoked sessions still valid | Page immediately, 24/7, incident commander assigned, status page within 15 min |
| **SEV-2** | Major functional degradation or a high-severity defect with a plausible path to compromise | Control API down; gateway serving stale policy; event processor crash-looping (S-04); auth lockout storm; WAF bypass confirmed | Page during business hours + on-call, 30 min acknowledgement |
| **SEV-3** | Limited impact, workaround exists, or a confirmed non-exploitable weakness | Ingest returning 500 during Redis blip (S-05); docs exposed (S-02); a single tenant's policy not publishing | Ticket, next business day |
| **SEV-4** | Informational, hygiene, or dependency advisory | npm high advisory with no reachable path (S-10); missing alert (S-12) | Backlog with owner |

Severity is set by the incident commander, not by the reporter, and can be raised at any time.
When in doubt between two levels, choose the higher one.

---

## 2. Roles

| Role | Responsibility |
| --- | --- |
| **Incident Commander (IC)** | Owns severity, decisions, timeline; the only person who authorises destructive actions (consumer reset, DB restore, DNS cutover) |
| **Ops Lead** | ECS/ALB/RDS/Redis/Kinesis actions, rollbacks, scaling |
| **Security Lead** | Evidence, scope, containment of credential/session abuse, customer notification input |
| **Comms Lead** | Status page, customer and internal updates, regulator/law-enforcement liaison if needed |
| **Scribe** | Timestamped decision log; captures commands run and their output |
| **Subject Expert** | Service owner (API, gateway, pipeline, AI) |

One person may hold multiple roles in a small response, but the IC must not also be the person
executing changes.

---

## 3. Detection sources

| Source | Signal | Current state |
| --- | --- | --- |
| ALB | 5xx, unhealthy targets, p95 latency | CloudWatch alarms defined |
| ECS | CPU, task restarts, deployment failures | CloudWatch alarms defined |
| RDS | CPU, storage, connections | CloudWatch alarms defined |
| ElastiCache | CPU, evictions | CloudWatch alarms defined |
| Kinesis | `GetRecords.IteratorAgeMilliseconds` > 5 min | Alarm defined |
| Application logs | 401/403/429 spikes, `challenge_unavailable`, ingest 5xx, processor `fatal` | Metric filters + alarms defined (S-12); SNS delivery unverified |
| Gateway intel | `X-ShieldX-Intel-*` block spikes | Logs only |
| Auth | Lockout spikes, MFA failures | `auth_failure`/`auth_lockout` alarms defined (S-12); MFA failures logs only |
| External | Customer report, abuse mailbox, cloud provider notice | Manual |

**Known detection gap.** Application-security alarms for consumer lag, repeated auth failures,
WAF block spikes, challenge fail-open and ingest 5xx are now defined in
`infrastructure/aws/modules/shieldx/observability.tf` and publish to the existing SNS topic. They
are **not yet proven in AWS**: SNS subscription acknowledgement and end-to-end delivery still
need a staging test. Until then, treat "no alarm" as "not monitored", not "healthy".

---

## 4. First 15 minutes

1. **Acknowledge and declare.** Create an incident channel, assign IC/scribe, record start time.
2. **Establish scope.** Which hostnames/tenants/services are affected? Is it availability, data
   integrity, or confidentiality? Do not speculate in writing.
3. **Preserve evidence before changing anything** when compromise is suspected:
   - Snapshot relevant CloudWatch log streams (or `aws logs create-export-task`).
   - Copy ALB access logs for the window.
   - Record ECS task IDs and image digests.
   - `pg_dump` the affected tenant rows if data exfiltration is suspected (read-only).
4. **Stop the bleeding with the least destructive control** (§6 playbooks): disable a route, revoke
   sessions, rotate one secret, block a CIDR at WAF. Avoid full-service shutdown unless data is
   actively being corrupted.
5. **Communicate.** Internal update within 15 min for SEV-1/2. External status page for SEV-1.
6. **Start the timeline.** Every action gets a timestamp, actor and result.

---

## 5. Evidence handling

- Prefer exporting logs to a dedicated S3 bucket/prefix with object lock over editing in place.
- Do not delete malicious rows before capturing them; export first, then remove.
- Record request IDs (`X-Request-Id` / `X-Shieldx-Request-Id`) for every suspicious request.
- For session abuse, capture `Session` metadata (created, last used, IP) before revocation.
- Hash exported artifacts (`sha256sum`) and store the manifest with the incident record.
- Chain of custody: who accessed the evidence, when, and why.
- Never paste secrets, session tokens or customer PII into the incident channel; reference secret
  ARNs and row IDs instead.

---

## 6. Playbooks

### P1 — S-01: internal gateway endpoints reached from the internet

**Indicators:** requests to `/healthz`, `/readyz`, `/internal/waf/test`, `/health/policy`,
`/health/abuse` on the public `edge.*` hostname; `Host` header of `127.0.0.1`, `localhost` or
`gateway`; unauthenticated 200 on `/internal/*`.

**Immediate containment (IC approval):**
1. At the ALB/WAF, block requests whose `Host` is `127.0.0.1`, `localhost`, `gateway`, or an IP
   literal. Add a WAF rule scoped to the edge listener.
2. If abuse is active, detach the gateway target group or scale the service to zero only as a last
   resort (this stops all customer traffic).
3. Capture the offending request set (request IDs, source IPs, user agents) before blocking.

**Eradication:** deploy the fix that binds internal handlers to a loopback-only listener or requires
a signed internal header plus source-IP allow-list. Add the regression test: public listener with
`Host: 127.0.0.1` must return 404.

**Post:** review whether `/internal/waf/test` was used as a rule oracle or for resource exhaustion;
check gateway CPU and error rates for the window.

### P2 — Tenant data exposure or cross-tenant access

**Indicators:** 200 responses containing another organisation's IDs; RLS errors; reports of seeing
foreign data; unusual bulk reads.

1. Identify the tenant pair and endpoints from access logs.
2. Revoke all sessions for the affected users (`Session` delete + rotate signing key if the scope is
   unclear).
3. Snapshot the rows returned (do not delete).
4. Check `audit_logs` for privileged reads/writes in the window.
5. Determine whether the cause is an authorisation bug, a missing RLS policy, or an operational
   mistake (e.g. connecting as a superuser).
6. Fix, add a regression test that attempts the exact cross-tenant request, and re-run the Phase 15
   tenancy matrix.
7. Notify legal/comms; follow the contractual breach-notification timeline.

### P3 — Credential or secret exposure

1. Identify the secret type: session signing key, ingest token, DB password, AI internal token,
   GitHub OIDC role, AWS access key.
2. Rotate it in Secrets Manager; do not reuse the value.
3. Redeploy consumers; for the session key this invalidates all sessions (expected).
4. For the ingest token, update gateways first, then the control API, to avoid a 401 gap.
5. Search logs and CloudTrail for use of the old credential.
6. If an AWS key leaked, disable it immediately and review CloudTrail for the exposure window.

### P4 — Event processor crash loop (S-04)

**Indicators:** ECS task restarts; log line `MaxRetriesPerRequestError` or unhandled ioredis error;
iterator age rising.

1. Confirm Redis/ElastiCache health. If Redis is down, this is a dependency incident, not a code
   incident; fix Redis first.
2. Stop the restart storm if it is masking other alarms: set the service desired count to 0
   temporarily (IC approval).
3. After Redis is healthy, scale back to 1 and confirm the consumer group is created and the task
   logs `Event bus consumer started`.
4. Watch iterator age/stream lag. Expect **slow** drain (S-09). If lag is not falling, see P5.

### P5 — Event backlog / stale dashboards (S-09)

1. Quantify: Kinesis iterator age or Redis `XLEN`/`lag`/`pending`.
2. Confirm processor CPU and that it is not crash-looping.
3. If backlog is growing because ingest outpaces consumption, throttle ingest at the gateway/WAF
   (S-11 means the API limit is per batch, so it will not help).
4. If the backlog is unrecoverable within the SLA, the IC may authorise resetting the consumer to
   `LATEST` (Kinesis) or deleting the pending entries/stream (Redis). This **discards events**;
   record the dropped range and notify customers whose dashboards will have a gap.
5. Do not scale the processor beyond 1 until shard ownership is implemented — two consumers on one
   Kinesis shard will duplicate/compete.

### P6 — Control API outage

1. Check ALB target health and ECS service events.
2. If a deployment caused it, roll back:
   `scripts/aws/rollback-service.sh --environment production --service control-api`.
3. If it is a dependency (DB/Redis/Kinesis), follow the matching playbook. The gateway will keep
   serving cached policy; confirm `/readyz` and `/health/policy`.
4. If it is a migration failure, the migration task should have stopped before traffic shifted;
   verify services are still on the previous revision.

### P7 — Gateway / edge outage or abuse

1. Distinguish origin failure from gateway failure: check gateway logs for upstream errors vs. its
   own 5xx.
2. If one origin is failing, disable that website's protection/policy (control API) so the gateway
   fails over or returns a controlled error instead of a timeout storm.
3. If a volumetric attack is in progress: enable/raise WAF rate-based rules, block offending ASNs/CIDRs
   at WAF, and engage AWS Support (no Shield Advanced is configured — see `aws-production.md`).
4. If Redis is down, expect per-instance counters and possible rate-limit drift; do not restart the
   gateway unnecessarily.
5. If CHALLENGE is failing open (`challenge_unavailable` in logs), set
   `GATEWAY_ABUSE_CHALLENGE_SECRET` and redeploy, or temporarily switch the affected rule to BLOCK.

### P8 — Ingest failures (S-05)

1. `500 INTERNAL_ERROR` from `/api/internal/events/ingest` during a Redis/Kinesis outage is expected
   behaviour today but wrong. Treat it as a dependency incident.
2. Tell gateway operators to buffer/retry; the current API does not emit `Retry-After`.
3. After the dependency recovers, confirm events flow and check the dedup TTL window (900 s) so a
   retry does not silently drop or duplicate.

### P9 — AI service compromise or prompt-injection concern

1. The AI service has no tools and no cloud credentials by design; verify the deployed task role and
   network policy have not changed.
2. Confirm the provider is the deterministic local provider or an approved external one, and that
   only redacted data is sent.
3. Disable the AI feature flag if outputs are being trusted for enforcement; the gateway does not
   depend on AI for blocking.
4. Rotate the internal AI bearer token and redeploy.

### P10 — Dependency / supply-chain advisory

1. Confirm the vulnerable package is present in the running image (`npm ls`, SBOM, Trivy).
2. Assess reachability (§ Known Vulnerabilities). A build-time-only package is not a production
   incident.
3. If runtime-reachable and exploitable, roll back to a previous image or apply an override and
   redeploy.
4. Record a risk acceptance with owner and expiry only if no fix exists.

### P11 — Database failover / corruption

1. Multi-AZ failover: confirm RDS event, verify app reconnects, run smoke tests.
2. Corruption or destructive migration: follow [DR plan §5.5](./phase15-disaster-recovery-plan.md#55-database-corruption--bad-migration).
3. Freeze writes and deployments before restoring; record the recovery timestamp.

---

## 7. Communication templates

**Internal (SEV-1/2, first update)**
```
[SEV-x] <short title>
Impact: <who/what>
Start: <UTC>
Current action: <containment>
Next update: <UTC + 30 min>
IC: <name>  Scribe: <name>
```

**Customer status page (SEV-1)**
```
We are investigating an issue affecting <service/region>. Some customers may experience
<impact>. We have taken steps to <containment>. The next update will be posted by <time>.
```

Do not name the vulnerability, the affected tenant, or speculative root cause in customer-facing
text until the Security Lead approves it.

---

## 8. Recovery and closure

- Declare recovered only after: dependency healthy, smoke tests pass, error rate back to baseline
  for 30 min, and backlog/lag is falling or explicitly written off.
- Keep the incident open until the post-incident review is scheduled.
- Restore any temporarily weakened control (WAF rule, rate limit, challenge mode, scaling).
- Rotate any credential that was exposed or handled during the response.

### Post-incident review (within 5 business days)

1. Timeline with detection, declaration, containment, recovery times.
2. Measured RTO/RPO vs. targets (DR plan §1).
3. Root cause and contributing factors (technical and process).
4. What detection should have fired and did not (feed S-12).
5. Action items with owner, priority and due date; link to the vulnerability register.
6. Update this runbook and the DR plan with anything that was wrong or missing.

---

## 9. Contacts and escalation (placeholders)

| Role | Contact | Escalation |
| --- | --- | --- |
| On-call platform | Pager rotation | 15 min → secondary |
| Security on-call | Pager rotation | 15 min → Security Lead |
| Incident Commander | Rotation | — |
| AWS Support | Business/Enterprise plan | Severity per plan |
| Legal / privacy | — | SEV-1 data exposure |
| Comms | — | SEV-1 customer messaging |

Populate real names, phone numbers and pager schedules before launch. An empty contact table is a
release blocker for SEV-1 response.

---

## 10. Gaps in this runbook

- No paging integration exists; alarms publish to SNS only.
- Application-security alarms are defined (S-12) but SNS delivery is unproven, so several playbooks still depend on manual discovery until a staging test confirms paging.
- Playbooks P1, P4, P5, P7 include actions that have only been exercised locally or not at all.
- No formal breach-notification timeline or legal contact is recorded.
- No automated evidence export; log retention and export must be verified in the AWS account.
