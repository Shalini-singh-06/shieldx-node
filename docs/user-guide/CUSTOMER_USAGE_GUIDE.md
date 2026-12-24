# Welcome to ShieldX — What You Can Do and How

You have purchased ShieldX. This guide is for **you as a customer**: what the
product lets you do, where to find it, and the exact clicks to get it done.

- **App:** http://localhost:5173 (production URL provided at onboarding)
- **First login:** the email address you purchased with, plus the password you
  set during registration.
- **Your organization:** every screen is scoped to one organization. Use the
  switcher in the top bar if you belong to more than one.

---

## 1. What you get

| Capability | What it means for you | Where it lives |
|---|---|---|
| **Website protection** | Put your domains behind ShieldX and control what reaches your origin | Protect → Websites and Domains |
| **Attack visibility** | See every request, what was blocked, challenged or allowed | Monitor → Traffic Analytics, Security Events |
| **Web application firewall** | Block SQL injection, path probes, bad user agents and custom patterns | Protect → WAF Management |
| **Bot control** | Decide which automated traffic is allowed, challenged or blocked | Protect → Bot Management |
| **IP reputation** | Block or trust specific addresses and ranges | Protect → IP Reputation |
| **Threat intelligence** | Track indicators and feeds relevant to your traffic | Protect → Threat Intelligence |
| **API security** | Inventory API endpoints and see abuse findings | Protect → API Security |
| **Incident response** | Track incidents, timelines, owners, SLAs and post-incident reports | Monitor → Security Incidents |
| **Investigation** | Drill from any event into the full request context | Monitor → Investigation |
| **AI security analyst** | Ask questions about your security data (advisory only) | Monitor → AI Security Analyst |
| **Reports** | Generate, download and export audit-ready reports | Operate → Reports |
| **Team & roles** | Invite colleagues with exactly the access they need | Organization → Team, Roles |
| **Integrations** | Send data to your SIEM, chat or ticketing tools | Operate → Integrations |
| **Audit trail** | See who changed what and when | Operate → Audit Logs |
| **Notifications** | Get told about incidents, reports and account events | Bell / Operate → Notifications |
| **Executive reporting** | Business impact, risk posture, compliance and trends | Executive |
| **Billing records** | See your plan, seats and invoices | Organization → Billing |
| **In-product documentation** | Searchable how-to help | Help → Documentation |

---

## 2. Your first day (about 30 minutes)

| # | Do this | Where | Done |
|---|---|---|---|
| 1 | Sign in and confirm your organization name and time zone | Organization → Settings | ☐ |
| 2 | Turn on MFA and save your recovery codes | Profile → Security | ☐ |
| 3 | Add your first domain (domain + origin) | Protect → Websites and Domains → Add website | ☐ |
| 4 | Point the DNS record at ShieldX (given on the website's setup screen) | Your DNS provider | ☐ |
| 5 | Invite your team with the right roles | Organization → Team | ☐ |
| 6 | Connect your SIEM/chat tool if you use one | Operate → Integrations | ☐ |
| 7 | Confirm traffic is flowing | Monitor → Traffic Analytics | ☐ |
| 8 | Generate your first report | Operate → Reports | ☐ |

> Steps 1–3, 5–8 work immediately. Step 4 (DNS) is done at your DNS provider —
> until it is done, the site will not receive live traffic.

---

## 3. Common jobs — step by step

### Job 1 — Protect a new website

**Goal:** put `portal.example.com` behind ShieldX.

1. Open **Protect → Websites and Domains**.
2. Select **Add website**.
3. Enter the **Domain** (`portal.example.com`) and **Origin hostname**
   (`origin.example.com`).
4. Choose the **Edge region** closest to your users and the **Environment**
   (`production`, `staging`, …).
5. Review and select **Finish**.
6. Open the site's **Security** view and copy the DNS target shown.
7. At your DNS provider, point the domain at that target.
8. Within a few minutes, **Monitor → Traffic Analytics** starts showing requests
   for the site.

**Tip:** repeat for each domain. Use **Environments** to keep staging and
production separate.

---

### Job 2 — See whether you are under attack right now

**Goal:** a fast read on current traffic.

1. Open **Monitor → Security Overview** — headline blocked/challenged/allowed
   counts and recent activity.
2. Open **Monitor → Traffic Analytics** — volume, geography and top paths.
3. Open **Monitor → Security Events** and filter **Action = BLOCK** for the last
   hour.
4. If something looks wrong, select an event to open **Investigation**.

**Tip:** keep **Security Health Score** bookmarked — it summarises overall
posture and highlights what needs attention.

---

### Job 3 — Investigate a single request

**Goal:** understand exactly why a request was blocked.

1. Go to **Monitor → Security Events**.
2. Search by IP, path, rule or event id.
3. Select the event.
4. Review the matched **rule**, **action**, **risk score**, country, user agent
   and full request detail.
5. If the block was wrong, note the rule id, then adjust it in
   **Protect → WAF Management** (or add an IP exception in **IP Reputation**).

**Tip:** the URL of an event is shareable — `/investigation/<eventId>` opens the
same view for a teammate.

---

### Job 4 — Respond to an incident

**Goal:** take an incident from open to resolved with a clean record.

1. Open **Monitor → Security Incidents**.
2. Select the incident (severity and status are shown in the list).
3. Change **Status** (Open → Investigating → Contained → Resolved).
4. Assign an **owner** and add **timeline notes** as you work.
5. When done, open **Post-Incident Reports** to capture the write-up.
6. Use **Incident SLA Settings** to define your response targets.

**Tip:** every status change and note is recorded, so the timeline doubles as
your audit evidence.

---

### Job 5 — Block or allow specific traffic

**Goal:** stop a pattern, or stop false positives.

| I want to… | Do this |
|---|---|
| Block a path or payload pattern | **Protect → WAF Management** → open/create a rule → set action **BLOCK** → save |
| Test a rule before enforcing | Open the rule → **Test (SIMULATE)** → enter a sample path → review the match |
| Block an abusive IP | **Protect → IP Reputation** → add the address → **Block** |
| Trust a partner's IP | **Protect → IP Reputation** → add the address → **Allow** |
| Change bot handling | **Protect → Bot Management** → adjust the policy for that bot category |
| Apply organisation-wide policy | **Protect → Security Policies** |

**Tip:** test with **SIMULATE** first; it shows what would have matched without
affecting live traffic.

---

### Job 6 — Produce a report for management or auditors

**Goal:** a downloadable record of your security posture.

1. Open **Operate → Reports**.
2. Select **Generate report**.
3. Enter a **Report name**, choose the **Environment**, and set the
   **Window (days)**.
4. Select **Generate** and watch the status.
5. Open the finished report and **download/export** it.
6. Find older reports under **Report history** using search and date filters.

**Tip:** for ad-hoc data, use the **Live exports** tab (events, incidents, audit
logs) instead of a stored report.

---

### Job 7 — Give leadership a business view

**Goal:** show risk and impact without operational detail.

1. Open **Executive → Executive Overview**.
2. Use **Risk & Security Posture**, **Business Impact**, **Security Trends** and
   **Compliance Overview** for the narrative.
3. Use **Executive Reports** to share a packaged summary.

**Tip:** the **Executive** role can be assigned to leadership so they see these
pages without access to configuration.

---

### Job 8 — Add your team with the right access

**Goal:** give people only what they need.

1. Open **Organization → Team**.
2. Select **Invite member**, enter the email and pick a role, then send.
3. Track **Pending invitations** — resend or revoke as needed.
4. Later, use the member actions menu to change a role or remove access.
5. Review what each role can do in **Organization → Roles**.

| Role | Give it to… |
|---|---|
| **Owner** | Founders/accountable owner (full control, including billing) |
| **Admin** | Your security lead who runs the account day to day |
| **Security Manager** | Whoever owns policies, WAF and the team's operations |
| **Security Analyst** | People investigating events and writing reports |
| **Security Operator** | People applying protections and handling incidents |
| **Read-only Viewer** | Stakeholders who only need to look |
| **Executive** | Leadership dashboards only |
| **Billing Manager** | Finance, for subscription and invoices |

**Tip:** invite people *after* you have set MFA on your own account, so the
owner account cannot be locked out.

---

### Job 9 — Connect your existing tools

**Goal:** get ShieldX data where your team already works.

1. Open **Operate → Integrations**.
2. Filter by **Not connected** to see what is available.
3. Open an integration and enter its credentials/endpoint.
4. Save, then confirm the status changes from **Not connected** to connected.
5. Check **Operate → Audit Logs** to confirm the change was recorded.

**Tip:** use the **Needs attention** filter weekly — it surfaces integrations that
stopped working.

---

### Job 10 — Check your plan, seats and invoices

**Goal:** know what you are paying for.

1. Open **Organization → Billing**.
2. Review **Current plan**, **Status**, **Seats** and the current period.
3. Open **Invoice history** and select an invoice to see line items.

**Important:** ShieldX does not yet have a payment provider connected. Your
subscription and invoices are real records from the platform, but this page
cannot take a card, charge you, or change your plan. Plan changes are handled by
your ShieldX account contact until checkout is enabled. Anything that looks like
a "buy" button does not exist — by design.

---

### Job 11 — Keep your account secure

1. **Profile → Security** — enable MFA, save recovery codes.
2. **Profile** — change your password; review **active sessions** and revoke any
   you do not recognise.
3. **Organization → Settings** — set a security contact email and session
   timeout.
4. **Notifications** — make sure security alerts are enabled.

**Tip:** owners and admins are required to have MFA. If you are prompted for a
code you did not expect, revoke sessions immediately and contact support.

---

### Job 12 — Get help without leaving the app

1. Open **Help → Documentation** and search (try "reports", "invite", "MFA").
2. Open **Monitor → AI Security Analyst** for questions about your own data —
   answers are advisory and clearly labelled.
3. If you are stuck, contact your organization Owner/Admin, or ShieldX support
   with the page name and the error shown.

---

## 4. What is included vs what needs setup

| Item | Status on day one |
|---|---|
| Dashboard, events, incidents, WAF, reports, team, notifications, docs | **Included and usable immediately** |
| Live traffic for a new domain | **Needs DNS cut-over** at your provider |
| Email verification / invitation delivery | **Needs an email provider**; local environments show tokens instead |
| Card payment, plan self-service upgrade | **Not available** — no payment provider connected |
| File/evidence uploads | **Not available** — no object storage configured |
| SSO | Available only when enabled for your organization |

---

## 5. Honest notes

- Demo data shipped for evaluation is **simulated and labelled** as such — it is
  never mixed with your organization's real data.
- Analytics dashboards only show data ShieldX actually recorded; empty charts
  mean no traffic, not a bug.
- Long lists return at most 2,000 rows per request — use filters, search and date
  ranges.
- Reports and AI output are advisory; they do not change your configuration on
  their own.

---

## 6. Support

| Question type | Go to |
|---|---|
| "How do I…?" | Help → Documentation |
| "Why was this blocked?" | Monitor → Investigation, then your WAF rule |
| "Who changed this?" | Operate → Audit Logs |
| "What am I paying for?" | Organization → Billing |
| "I need access" | Your organization Owner or Admin |
| "Something is broken" | ShieldX support with page, time, account and error text |
