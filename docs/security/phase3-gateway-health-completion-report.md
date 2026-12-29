# Phase 3 — Gateway Health & Telemetry Monitoring Report

Date: 29 December 2026
Scope: Verified gateway liveness and ingest telemetry for ShieldX
Status: **Phase 3 complete. Phase 4 not started.**

---

## 1. What this phase adds

Phase 1 and 2 made the Activity Logs screen complete and investigable. Phase 3
answers a different question: **is the gateway actually reporting right now?**

- A **Gateway Health** screen listing every gateway known to the organization,
  with its status, last verified signal, last event, event totals and failures.
- A **status model** driven only by a verified heartbeat or an accepted ingest
  batch: Healthy, Delayed, Offline, Unknown.
- A **heartbeat endpoint** so a gateway can prove it is alive even when its
  website is legitimately quiet.
- **Evidence-backed alerts** for offline gateways, stopped telemetry, ingestion
  failures and delayed processing, delivered as notifications.
- **Website integration**: each website's security page now shows the telemetry
  of the gateways reporting for it, and protection is downgraded when its
  gateway is offline.

The guiding rule: ShieldX never infers health from a gateway ID, from an old
event, or from the absence of events.

## 2. Why this was needed

Before this phase, ShieldX knew that events existed but could not say whether the
gateway that produced them was still connected. That created two opposite
failures:

- A gateway could stop sending and still look fine because old events remained in
  the database.
- A website with genuinely little traffic could look broken simply because no
  new events arrived.

Both are now handled with one verified signal and a clearly labelled status.

## 3. Status model

`lastSignalAt` is the newest of:

- the last **heartbeat** the gateway sent, and
- the last **accepted ingest batch**.

Historical security events are never used as a health signal.

| Status | Condition | Meaning |
| --- | --- | --- |
| **Healthy** | Verified signal within the healthy window (default 5 minutes) | The gateway is reporting normally |
| **Delayed** | Signal older than healthy, within the delayed window (default 1 hour) | Telemetry is arriving late |
| **Offline** | No verified signal beyond the delayed window | The gateway is treated as down |
| **Unknown** | No heartbeat and no accepted batch ever | Health cannot be verified; **never shown as healthy** |

Gateways discovered only from historical events are **Unknown**, with an explicit
explanation on screen. They are not counted as healthy and do not raise an
offline alert, because ShieldX has no evidence either way.

## 4. Gateway overview

The **Monitor → Gateway Health** screen shows:

- **Summary counts** for Healthy, Delayed, Offline and Unknown.
- **A gateway table** with gateway ID, status badge, last verified signal (age and
  exact time), last event received, events received, associated websites and
  alert count.
- **Filters** by status and a search box for the gateway ID. Filtering never
  changes the summary counts.
- **A detail panel** for one gateway with:
  - active alerts and their messages,
  - last heartbeat and last accepted batch, both labelled as ShieldX receive time,
  - last verified signal and its age,
  - heartbeat support,
  - last event received (ShieldX time) and last event occurred (gateway time),
  - total events, last batch ID, events in the last batch,
  - failed ingest attempts with the last failure time and reason,
  - associated websites with a link to each website's security page.

Every missing value shows **Not recorded** or **No verified signal yet**. Nothing
is estimated.

## 5. Heartbeat

Gateways can now call:

```
POST /api/internal/gateways/heartbeat
Authorization: Bearer <EVENT_INGEST_TOKEN>
```

with their organization ID and gateway ID. The **server receive time** is the
signal; the gateway's own `sentAt` is accepted for diagnostics and ignored for
health. This means a gateway with a wrong clock cannot make itself look healthy
or unhealthy.

The full contract, recommended interval and settings are documented in
`docs/integrations/external-gateway-telemetry.md`.

## 6. Alerts

Alerts are produced only from stored evidence:

| Alert | Raised when | Severity |
| --- | --- | --- |
| **Gateway offline** | Status is Offline (a verified signal exists but is too old) | Critical |
| **Telemetry stopped** | The gateway is still reachable but has sent no events for the telemetry-stop window (default 24 hours) and has sent events before | Warning |
| **Ingestion failures** | Rejected ingest attempts were recorded inside the failure window (default 1 hour) | Warning |
| **Delayed processing** | Status is Delayed | Warning |

Rules that prevent noise:

- **Unknown gateways never alert.** No evidence means no claim.
- **A quiet website is not an alert by itself.** *Telemetry stopped* requires a
  verified signal and prior events, and uses a deliberately long default window.
- **Offline suppresses the stopped-telemetry alert**, so one problem is not
  reported twice.
- Alerts appear on the gateway, on the affected website, and as notifications.
  A background sweep raises them even when nobody has the dashboard open, and the
  same alert is not repeated inside the dedupe window (default 6 hours).

## 7. Website overview integration

Each website's security page now has a **Gateway telemetry** card:

- overall telemetry status and a plain-language explanation,
- last verified signal and age,
- last heartbeat and last event (ShieldX time),
- events received and failed ingest attempts,
- the gateways reporting for this website,
- active telemetry alerts,
- a link to Gateway Health.

Multiple gateways can report for one website. The website headline follows the
most recent verified signal, and alerts from every reporting gateway are
surfaced.

**Protection honesty:** a website that was Protected through gateway
verification is downgraded when its gateway is **Offline**. An **Unknown**
gateway does not erase a previously stored traffic verification, but it is never
treated as proof of protection on its own. No events never means "secure".

## 8. Database changes

Two additive migrations:

1. **Gateways table** — one row per organization + gateway ID, storing first seen,
   last heartbeat, last ingest, last event (received and gateway time), total
   events, last batch details, failed attempts and last failure.
2. **Reported website IDs** — the website IDs a gateway reported in accepted
   batches, stored as an array and used only for association.

Both migrations backfill existing gateways from historical events. Because those
gateways have no stored heartbeat or ingest signal, they are correctly **Unknown**
until they report again. Existing tables, indexes and tenant row-level security
are unchanged.

## 9. APIs

| Method | Route | Permission | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/organizations/:orgId/gateways` | `security_event:read` | List gateways with status, freshness, alerts and summary |
| `GET` | `/api/organizations/:orgId/gateways/:gatewayId` | `security_event:read` | One gateway's full telemetry |
| `GET` | `/api/organizations/:orgId/websites/:websiteId/telemetry` | `website:read` | Telemetry for the gateways reporting a website |
| `POST` | `/api/internal/gateways/heartbeat` | ingest bearer token | Gateway liveness signal |

All organization routes are tenant-scoped. A gateway or website from another
organization returns not-found, not a hint that it exists.

## 10. Configuration

| Setting | Default | Purpose |
| --- | --- | --- |
| `GATEWAY_HEALTHY_WITHIN_SECONDS` | `300` | Healthy window |
| `GATEWAY_DELAYED_WITHIN_SECONDS` | `3600` | Delayed window |
| `GATEWAY_TELEMETRY_STOP_WITHIN_SECONDS` | `86400` | Silence before *telemetry stopped* |
| `GATEWAY_FAILURE_WINDOW_SECONDS` | `3600` | Recent-failure window |
| `GATEWAY_ALERT_SWEEP_ENABLED` | `true` | Enable the notification sweep |
| `GATEWAY_ALERT_SWEEP_SECONDS` | `300` | Sweep interval |
| `GATEWAY_ALERT_DEDUPE_SECONDS` | `21600` | Duplicate-alert window |

Thresholds are clamped so the healthy window can never exceed the delayed window.

## 11. Tests and verification

| Check | Result |
| --- | --- |
| Gateway health unit tests (status boundaries, no-signal, alert suppression, freshness, website aggregation) | 10 / 10 passed |
| Gateway health integration tests (heartbeat auth, healthy, unknown, ingest association, duplicate batch, rejected batch, tenant isolation, offline, delayed, backfilled unknown, filters, notifications, protection downgrade) | 13 / 13 passed |
| Full control API suite | Only the 3 pre-existing unrelated suites fail (MFA, WAF snapshot, onboarding); no new failures |
| Frontend type check | Passed |
| Frontend tests (including gateway presentation helpers) | 14 / 14 passed |
| Backend builds (database, event processor, control API) | Passed |

Local end-to-end verification:

- A heartbeat moved a gateway to **Healthy** and the website telemetry card
  reflected it.
- An accepted batch associated the website with the gateway immediately.
- A rejected batch produced an **ingestion failure** alert.
- An old verified signal produced **Delayed**, then **Offline**, with the correct
  alert and the website protection downgrade.
- Backfilled gateways showed **Unknown** with the "no verified signal" note.
- A gateway with no events showed **Unknown** rather than an offline alert.
- Tenant B could not see tenant A's gateways.
- No console errors.

## 12. Remaining issues

1. **Gateway code not compiled here.** The Go gateway is outside this repository
   and there is no Go toolchain on this machine, so heartbeat sending is
   documented but unverified in Go. Run `go build ./...` and `go test ./...` on a
   machine with Go.
2. **No live gateway traffic yet.** Verification used real collector ingests and
   real heartbeat calls, which exercise the same paths, but production gateway
   traffic should still be run.
3. **Backfilled gateways are Unknown.** That is intentional: past events are not
   proof of current health. They become Healthy once they heartbeat or ingest
   again.
4. **Local verification rows.** Verification gateways and alerts exist only in
   the local development database and can be removed on request.

Phase 4 has not been started.
