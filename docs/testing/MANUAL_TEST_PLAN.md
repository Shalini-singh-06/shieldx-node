# ShieldX Manual Test Plan

A practical, checklist-driven plan for testing ShieldX by hand in a local
environment. Run it top to bottom; tick each case and log anything that fails.

- **App:** http://localhost:5173
- **API health:** http://localhost:3000/health
- **Suggested time:** ~60–90 minutes for the full pass, ~25 minutes for the
  smoke subset (cases marked **SMOKE**).

---

## 1. Before you start

### 1.1 Check the services

```bash
# from the backend repo root
curl -s -o /dev/null -w "api %{http_code}\n" http://localhost:3000/health
curl -s -o /dev/null -w "web %{http_code}\n" http://localhost:5173/
```

Both should print `200`. If not, start Postgres, Redis, the control API and the
frontend.

### 1.2 Seed the demo data

The demo seed creates a **separate, clearly labelled** demo organization and
never touches your real local account.

```bash
node scripts/demo/seed-demo.mjs
```

It prints the organization, login, and data counts. Run it again any time to
reset the demo dataset.

### 1.3 Know your test accounts

| Account | Password | Role | Notes |
|---|---|---|---|
| `demo.owner@shieldx.local` | `ShieldX-Demo-2026` | OWNER | Full access, demo org |
| `demo.analyst@shieldx.local` | `ShieldX-Demo-2026` | SECURITY_OPERATOR | Write access, no admin |
| `demo.viewer@shieldx.local` | `ShieldX-Demo-2026` | READ_ONLY_VIEWER | Read-only checks |
| `admin@shieldx.local` | *(your local password)* | — | Your own workspace; do not seed over it |

MFA is bypassed locally when `AUTH_MFA_DISABLED=true`, so these accounts sign in
with email + password only. To test the real MFA challenge, set
`AUTH_MFA_DISABLED=false`, restart the API, and print a code with:

```bash
node scripts/demo/print-totp.mjs
```

### 1.4 How to test well

- Use a **normal window for owner**, an **incognito window for viewer** so
  sessions don't mix.
- Keep **DevTools open** (Console + Network) — any red console error or 5xx is a
  defect.
- For every list, test **happy path + empty/filtered path + error path**.
- Note the **URL** of any broken screen.
- Test **refresh (F5)** on each page and **deep-link** by pasting the URL in a new
  tab.

### 1.5 How to log a defect

Copy this block per issue:

```text
ID:            BUG-___
Title:
Severity:      Blocker / Critical / Major / Minor / Cosmetic
Area:          e.g. Reports → Generate
Environment:   local · Chrome ___ · OS ___
Account/role:  demo.owner / OWNER
Steps:         1. … 2. … 3. …
Expected:
Actual:
Evidence:      screenshot / console error / network response
```

Severity guide:

- **Blocker** — cannot sign in, app crashes, data lost.
- **Critical** — core workflow broken (onboarding, reports, incidents).
- **Major** — feature partially broken, wrong data shown.
- **Minor** — poor message, layout glitch, missing state.
- **Cosmetic** — spacing, typos, colour.

---

## 2. Smoke subset (do these first)

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| SMOKE-01 | App loads | Open `/` | Redirects to `/login` when signed out | |
| SMOKE-02 | Owner login | Sign in as demo owner | Lands on `/overview` with demo org, no MFA prompt | |
| SMOKE-03 | Refresh keeps session | Press F5 on `/overview` | Stays signed in, same org | |
| SMOKE-04 | Navigate every group | Click each sidebar group once | Every page renders without console errors | |
| SMOKE-05 | Deep link | Paste `/reports` in a new tab | Loads reports, not login/404 | |
| SMOKE-06 | Logout | Avatar → Sign out | Returns to `/login`; back button does not restore the app | |

---

## 3. Authentication

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| AUTH-01 | Register | `/register`, fill valid details | Account created, verify-email screen shown | |
| AUTH-02 | Password rule | Register with 8-char password | Inline validation, account not created | |
| AUTH-03 | Mismatched passwords | Fill different confirm password | Inline error, submit blocked | |
| AUTH-04 | Duplicate email | Register an existing email | Friendly "already registered" error | |
| AUTH-05 | Verify email | Open the verification link/token | Email verified, redirected to sign in | |
| AUTH-06 | Login wrong password | Wrong password 1× | Generic invalid-credentials message | |
| AUTH-07 | Login lockout | Wrong password repeatedly | Temporary lockout message after the limit | |
| AUTH-08 | Forgot password | `/forgot-password`, submit email | Neutral confirmation (no account enumeration) | |
| AUTH-09 | Reset password | Use reset token, set new password | Can sign in with the new password | |
| AUTH-10 | MFA challenge *(optional)* | Set `AUTH_MFA_DISABLED=false`, restart, sign in | 6-digit code screen; wrong code rejected; right code accepted | |
| AUTH-11 | Session expiry | Delete the session cookie, click a nav item | Redirected to `/login` with a clear message | |

---

## 4. Onboarding (fresh journey)

Use a **brand-new email** so onboarding actually runs.

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| ONB-01 | Entry redirect | Sign in as a user with no org | Redirected to `/onboarding` | |
| ONB-02 | Create org | Fill name, type, size, industry, country, timezone | Org created, become OWNER | |
| ONB-03 | Validation | Submit org form empty | Field-level errors, nothing saved | |
| ONB-04 | Security step | Enrol MFA (or bypass) | Step completes, session scoped to org | |
| ONB-05 | Profile step | Add description, contact email | Saved; values persist on reload | |
| ONB-06 | Team step | Invite 2 emails with roles | Rows show "Invited"; no duplicate rows | |
| ONB-07 | Preferences | Toggle preferences, save | Saved; persists after reload | |
| ONB-08 | Complete step | Review list | Shows completed vs skipped steps correctly | |
| ONB-09 | Finish | Click Finish | Redirected to `/overview` | |
| ONB-10 | Resume | Close browser mid-journey, sign in again | Returns to first unfinished step | |
| ONB-11 | Banner | With onboarding incomplete, open `/overview` | Redirected to onboarding (workspace gated) | |
| ONB-12 | Already complete | Sign in as demo owner | Goes straight to `/overview` | |

---

## 5. Navigation & shell

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| NAV-01 | Active state | Open `/websites` | Sidebar highlights "Websites and Domains" | |
| NAV-02 | Nested active state | Open `/websites/<id>/security` | Websites item stays highlighted | |
| NAV-03 | Breadcrumbs | Open an incident detail | Breadcrumb shows Incidents → detail; parent link works | |
| NAV-04 | Back navigation | Open detail, press Back | Returns to the list with filters intact | |
| NAV-05 | Invalid route | Open `/this-does-not-exist` | Not Found page with a link back | |
| NAV-06 | Collapsed sidebar | Collapse and expand | Labels/tooltips usable, no layout break | |
| NAV-07 | Global search | Search "rep" | Finds Reports, opens it | |
| NAV-08 | Org switcher | Open the switcher | Shows only orgs you belong to | |
| NAV-09 | Permission nav | Sign in as viewer | Admin-only items hidden, not clickable-to-error | |

---

## 6. Dashboard & monitoring

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| DASH-01 | Overview stats | Open `/overview` | Counts match demo data (48 events, 3 incidents) | |
| DASH-02 | Charts render | Scroll overview | Charts draw, no console errors | |
| DASH-03 | Empty org | Sign in as a fresh org with no data | Empty states with guidance, not blank boxes | |
| DASH-04 | Traffic analytics | `/traffic` | Filters by range/environment work | |
| DASH-05 | Events list | `/events` | Pagination/search work; total matches | |
| DASH-06 | Event detail | Open an event | Shows rule, action, risk score, raw details | |
| DASH-07 | Event filters | Filter action=BLOCK | Only blocked events; count updates | |
| DASH-08 | Investigation | `/investigation` | Loads; deep link `/investigation/<eventId>` works | |
| DASH-09 | Security health | `/security-health` | Score and factors render | |
| DASH-10 | AI analyst | `/ai-analyst` | Existing analyses load; new analysis is labelled advisory | |

---

## 7. Protection modules

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| PROT-01 | Websites list | `/websites` | 2 demo sites with health/region | |
| PROT-02 | Add website | `/websites/new` → domain/origin → region/env → Finish | Site created and listed | |
| PROT-03 | Add website validation | Submit empty/duplicate domain | Clear error, no partial record | |
| PROT-04 | Website security | Open a site's security view | Traffic/threat panels scoped to that site | |
| PROT-05 | WAF list | `/waf` | 2 custom rules listed | |
| PROT-06 | WAF editor | Open a rule, change action, save | Saved; change visible after reload | |
| PROT-07 | WAF test | Run Test (SIMULATE) with `/wp-admin/setup-config.php` | Reports a match without blocking real traffic | |
| PROT-08 | Policies | `/policies` | Baseline policy and version visible | |
| PROT-09 | IP reputation | `/ip-reputation` | Lists/entries load; add + remove work | |
| PROT-10 | Bot management | `/bot-management` | Policies/sources render | |
| PROT-11 | Threat intelligence | `/threat-intelligence` | Simulated indicators are **labelled simulated** | |
| PROT-12 | API security | `/api-security` | 8 endpoints, 4 findings, report present | |
| PROT-13 | Environments | `/environments` | Environment management renders, no dead buttons | |

---

## 8. Incidents

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| INC-01 | List | `/incidents` | 3 incidents (CRITICAL/HIGH/MEDIUM) | |
| INC-02 | Detail | Open the SQL injection incident | Timeline, severity, status, assignee shown | |
| INC-03 | Status change | Move status Open → Investigating | Persists after reload; audit entry created | |
| INC-04 | Add note | Add a timeline note | Appears immediately, persists | |
| INC-05 | SLA settings | `/incidents/sla` | Save a target; persists | |
| INC-06 | Post-incident reports | `/incidents/reports` | List/generate works, no fake file | |
| INC-07 | Empty state | Fresh org → `/incidents` | Helpful empty state | |

---

## 9. Reports

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| REP-01 | Stored reports | `/reports` → Stored | History renders with status | |
| REP-02 | Generate | Generate report (name, env, window) | Status moves pending → ready; row appears | |
| REP-03 | Download | Download a ready report | Real file downloads; opens correctly | |
| REP-04 | Live export | Live exports tab → run | Export reflects current data | |
| REP-05 | Filters | Search + date range | Results narrow correctly | |
| REP-06 | Empty/error | Filter to no results | Empty state, not a blank table | |

---

## 10. Notifications

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| NOT-01 | Bell | Open bell menu | Recent notifications + unread count | |
| NOT-02 | Centre | `/notifications` | All/Unread tabs work | |
| NOT-03 | Mark read | Open an unread item | Badge count decreases | |
| NOT-04 | Mark all | Click Mark all as read | Count goes to 0, persists on reload | |
| NOT-05 | Delete | Delete with confirmation | Item removed; cancel keeps it | |
| NOT-06 | Search | Search a keyword | Matching items only | |
| NOT-07 | No permission | Sign in as a role without notification access | Friendly permission notice, no crash | |

---

## 11. Team, roles, settings

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| TEAM-01 | Member list | `/team` | 3 demo members with roles/last active | |
| TEAM-02 | Invite | Invite a new email | Pending invitation appears | |
| TEAM-03 | Duplicate invite | Invite the same email again | Clear "already invited/member" error | |
| TEAM-04 | Resend/revoke | Use invitation actions | State updates correctly | |
| TEAM-05 | Change role | Change analyst → manager | Persists; permissions reflect on next login | |
| TEAM-06 | Remove member | Remove a member (confirm) | Member gone; sessions revoked | |
| TEAM-07 | Owner protection | Try to remove/demote the last owner | Blocked with explanation | |
| TEAM-08 | Roles page | `/roles` | System roles read-only; permissions listed | |
| TEAM-09 | Org settings | `/settings/organization` | Save name/contact; persists | |
| TEAM-10 | Profile | `/profile` | Update name; change password; sessions listed | |
| TEAM-11 | RBAC write | As viewer, try to save a WAF change | Action hidden or rejected cleanly | |

---

## 12. Billing & integrations

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| BILL-01 | Subscription | `/billing` | Plan, status, seats from real records | |
| BILL-02 | Invoices | Invoice history | 2 demo invoices; open shows line items | |
| BILL-03 | No fake checkout | Look for Upgrade/Buy buttons | No simulated payment; missing-provider note shown | |
| BILL-04 | Empty billing | Fresh org | Empty state, no invented numbers | |
| INTG-01 | List | `/integrations` | 3 integrations with statuses | |
| INTG-02 | Filter | Filter "Not connected" | Correct subset | |
| INTG-03 | Configure | Open one, save credentials | Status updates; secrets masked | |
| INTG-04 | Invalid credentials | Save blank/invalid config | Validation error, nothing saved | |

---

## 13. Audit, docs, analytics, audit logs

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| AUD-01 | Audit logs | `/audit-logs` | 14 demo entries; filters work | |
| DOC-01 | Docs page | `/docs` | Sections load; search finds "reports" | |
| DOC-02 | Docs accuracy | Follow a documented step | Matches the real UI | |
| AN-01 | Non-admin access | `/platform/analytics` as demo owner | Access notice, no data leak | |
| AN-02 | Super-admin | As a SUPER_ADMIN with MFA | Real aggregates render | |

---

## 14. Quality & resilience

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| QUA-01 | API down | Stop the API, reload a page | Friendly error + retry, no white screen | |
| QUA-02 | Slow network | DevTools → Slow 3G | Loading skeletons, no layout jump | |
| QUA-03 | 401 handling | Expire the session mid-action | Redirect to login, no silent failure | |
| QUA-04 | Validation | Submit forms with bad input | Inline, specific messages | |
| QUA-05 | Confirm dialogs | Trigger a destructive action | Confirm required; cancel is safe | |
| QUA-06 | Tablet width | 768px viewport | Sidebar/tables usable | |
| QUA-07 | Mobile width | 390px viewport | No horizontal overflow on key pages | |
| QUA-08 | Keyboard | Tab through login + a form | Focus visible, enter submits | |
| QUA-09 | Console | Walk all pages | No uncaught errors / React warnings | |
| QUA-10 | Double submit | Click Save twice quickly | Only one request/record | |

---

## 15. Session & security checks

| ID | Test | Steps | Expected | ✅/❌ |
|---|---|---|---|---|
| SEC-01 | CSRF | Replay a mutating request without the CSRF token | Rejected | |
| SEC-02 | Cross-org | With viewer, request another org's data via URL | 404/403, no data | |
| SEC-03 | Logout everywhere | Profile → revoke sessions | Other sessions invalidated | |
| SEC-04 | Cookie flags | Inspect cookies in DevTools | HttpOnly; Secure in production | |
| SEC-05 | No secrets in UI | Search bundle/network for keys | None exposed | |

---

## 16. Wrap-up

1. Collect all `❌` rows into a defect list using the template above.
2. Re-test fixed defects on the same build.
3. Record the pass summary:

```text
Build/commit:
Date:
Tester:
Cases run: __ / __
Passed: __   Failed: __   Blocked: __
Blockers:
Sign-off: PASS / PASS WITH ISSUES / FAIL
```

4. Clean up the demo when finished:

```bash
node scripts/demo/cleanup-demo.mjs
```

This removes the demo org, demo users, their sessions and the MFA file, and
verifies the database is back to baseline.
