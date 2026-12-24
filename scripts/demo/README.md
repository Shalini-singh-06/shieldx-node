# ShieldX demo environment

Local-only demo dataset for showing the dashboard end to end. Nothing here is a
customer environment and nothing is deployed to the internet.

Everything created by the seed is **simulated data** (`simulated = true` on
events and intelligence), so the UI labels it honestly instead of pretending it
is observed production traffic.

## What the seed creates

- Organization **Northwind Commerce (Demo)** — slug `northwind-demo`
- Owner **demo.owner@shieldx.local** (password login + MFA/TOTP)
- Two extra team members:
  - `demo.analyst@shieldx.local` — SECURITY_OPERATOR
  - `demo.viewer@shieldx.local` — READ_ONLY_VIEWER
  - (same password as the owner, no MFA on the two members)
- 2 protected websites with verified domains, origins, SSL certificates
- Baseline policy, policy version, 2 custom WAF rules, IP lists, rate limits,
  temporary blocks, IP metadata, bot policies/sources/exceptions, threat feed
- 48 simulated security events spread over the last ~19 hours
- 3 incidents (CRITICAL/INVESTIGATING, HIGH/OPEN, MEDIUM/CONTAINED) with timelines
- Notifications, subscription/usage/invoices, 3 integrations
- API specification with 8 endpoints + 4 findings, API report
- 2 AI analyses + 3 pending AI recommendations
- 14 audit log entries

The real local `admin@shieldx.local` account and its organization are never
touched.

## Requirements

- Local PostgreSQL, control API on `http://localhost:3000`, and (for the WAF
  "Test" panel) the gateway running with its internal URL/token configured.
- Run from the backend repo root: `/home/jabit/Desktop/shieldx/shieldx-node`

## Create the demo

```bash
node scripts/demo/seed-demo.mjs
```

The seed prints the org id, login, data counts and the next steps. It is safe to
run again: it removes any previous demo data first.

The TOTP secret + recovery codes are written to `scripts/demo/.demo-mfa`
(mode `600`). Keep that file private; the cleanup script deletes it.

## Verify the demo end to end

With the control API running and the demo seeded:

```bash
node scripts/demo/verify-demo.mjs
```

It logs in with the demo owner (password + TOTP) and checks the real API
responses against the expected demo dataset: 3 incidents with their
severity/status, 48 simulated events and the action split, analytics totals,
2 websites, 2 WAF rules, 8 API endpoints, 4 findings, 1 specification,
2 AI analyses, 3 pending (`PENDING_APPROVAL`) recommendations, notifications,
billing/invoices, 3 integrations, 3 members, 14 audit entries and the
security-health score. Exit code is non-zero if any check fails.

## Log in

1. Open the dashboard, email `demo.owner@shieldx.local`, password
   `ShieldX-Demo-2026`.
2. It asks for a 6-digit code. Print the current one in a second terminal:

```bash
node scripts/demo/print-totp.mjs
```

3. Paste the code. You land on the demo organization as OWNER.

## Suggested click-through (about 10 minutes)

1. **Overview** — 48 simulated events, blocked/challenged split, top categories,
   top countries, top rules.
2. **Live traffic** — recent simulated events (honestly labelled simulated).
3. **Traffic / Events** — filter by action (BLOCK/CHALLENGE/ALLOW) and country;
   open an event to see the matched rule + risk score.
4. **Incidents** — open the CRITICAL "SQL injection campaign" incident, read the
   timeline, change status, add a note.
5. **WAF** — show the two custom rules; open "Block legacy admin path probes"
   and run **Test (SIMULATE)** with `/wp-admin/setup-config.php` to show the
   rule matching without blocking real traffic.
6. **API security** — spec imported, 8 endpoints, 4 findings, and the API report.
7. **AI Analyst** — the seeded incident analysis and the 3 pending
   recommendations (approve/ignore flow; actions are advisory only).
8. **Reports** — export CSV of events / incidents / audit logs.
9. **Team / Roles** — 3 members with different roles; system roles are read-only.
10. **Billing / Integrations** — subscription, 2 invoices, 3 integrations.
11. **Audit logs** — 14 entries showing the seeded history.

Optional RBAC demo: log in as `demo.viewer@shieldx.local` (same password, no MFA)
to show the read-only experience, or `demo.analyst@shieldx.local` for operator
actions.

## Remove the demo

```bash
node scripts/demo/cleanup-demo.mjs
```

This deletes the demo organization (cascading all tenant rows), the three demo
users, their login history and `scripts/demo/.demo-mfa`, then verifies the
database is back to the local baseline (1 real user / 1 org, all demo-owned
tables empty, and any pre-existing real workspace reports preserved).

## Honesty notes for the demo

- Events, intelligence and AI results are **simulated** and labelled as such.
- API report generation and AI answers run locally; no external provider is
  contacted for the demo dataset.
- This is a **local demo, not a production deployment**. Cloud infrastructure,
  backups/DR and image scanning are not exercised here.
