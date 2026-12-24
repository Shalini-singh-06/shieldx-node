# ShieldX User Guide — Step by Step

This guide walks a new customer through ShieldX from first visit to day-to-day
use. Every step below maps to a screen that exists in the current product.

- **App URL (local):** http://localhost:5173
- **Who this is for:** organization owners, admins, security analysts, and
  operators.
- **What you need:** a modern browser, a work email address, and a password of
  at least 12 characters.

> Depending on your role you may not see every menu item. Owners and admins see
> the full product; viewers, executives and billing managers see a subset.

---

## Part 1 — Get started (first 10 minutes)

### Step 1. Create your account

1. Open the app URL. You are redirected to **Sign in**.
2. Select **Create account** (or go to `/register`).
3. Fill in:
   - **Full name** — e.g. `Jordan Lee`
   - **Work email** — e.g. `you@company.com`
   - **Password** — at least 12 characters
   - **Confirm password** — repeat the same password
4. Select **Create account**.
5. You are sent to the **Verify your email** screen.

**If something goes wrong**

- "Email already registered" → sign in instead, or use **Forgot password**.
- Password rejected → it must be at least 12 characters and both fields must
  match.

### Step 2. Verify your email

1. The verify screen shows the address you registered with.
2. Open the verification link from your inbox.
3. The app confirms verification and sends you to sign in.

**Local/development note:** no email provider is configured in local
environments, so the verification token is surfaced by the API/development
database instead of being emailed. Ask your administrator for the link, or read
it from the API logs. In production this step will use a real email provider.

### Step 3. Sign in

1. Enter your **Work email** and **Password**.
2. Select **Sign in**.
3. If multi-factor authentication (MFA) is enabled on your account, enter the
   6-digit code from your authenticator app.
4. You land on your organization's dashboard — or on the onboarding flow if your
   organization setup is not finished.

### Step 4. Create your organization

On first sign-in, ShieldX opens the onboarding journey.

1. Enter **Organization name** — e.g. `Acme Security`.
2. Choose **Organization type** (Startup, Enterprise, Agency, Government, …).
3. Choose **Company size**.
4. Choose **Industry**.
5. Choose **Country** and **Time zone**.
6. Optionally add the company **Website**.
7. Select **Continue**.

ShieldX creates the organization, makes you its **Owner**, and saves this step
so you can resume later.

### Step 5. Secure the organization

1. The **Security** step asks you to enrol MFA.
2. Scan the QR code with an authenticator app (or copy the secret).
3. Enter the 6-digit code to confirm.
4. Save your **recovery codes** somewhere safe.
5. Continue — ShieldX switches your session into the new organization.

> **Local development/demo:** your administrator can set
> `AUTH_MFA_DISABLED=true` in the API environment to skip the code challenge
> while developing. This is ignored in production.

### Step 6. Complete the organization profile

1. Optionally upload a logo.
2. Review **Organization name** and add a **Description**.
3. Add a **Security contact email** (used for security notices).
4. Confirm the **Website**, **Industry** and related details.
5. Select **Save and continue**.

### Step 7. Invite your team (optional)

1. Enter one or more teammate email addresses.
2. Pick a **Role** for each invite (see the roles table below).
3. Select **Send invitation** for each row.
4. Invited people appear as **Pending invitations** until they accept.

You can skip this step and invite people later from **Team**.

### Step 8. Set notifications and preferences

1. Toggle the notification preferences you want (security alerts, incidents,
   reports, product updates).
2. Select **Save and continue**.

### Step 9. Review and finish

1. The **Complete** step lists every onboarding task and whether it was done or
   skipped.
2. Select **Finish**.
3. You are redirected to the **Security Overview** dashboard.

### Resuming onboarding later

If you close the browser mid-setup, ShieldX remembers your progress. Sign in
again and you are returned to the first unfinished step. A status banner on the
dashboard also links back to onboarding until it is complete.

---

## Part 2 — Use the dashboard

### Step 10. Orient yourself

The left sidebar groups the product:

| Group | What it is for |
|---|---|
| **Executive** | Business-level overview, risk posture, compliance, trends, incident summary |
| **Monitor** | Security overview, health score, traffic, events, incidents, investigation, AI analyst |
| **Protect** | Websites and domains, WAF, policies, environments, IP reputation, bot management, threat intelligence, API security |
| **Operate** | Reports, integrations, audit logs, notifications |
| **Platform** | Product analytics (super admins only) |
| **Help** | Documentation |
| **Organization** | Team, roles, billing, organization settings |

The **top bar** has global search, the notifications bell with an unread count,
your organization switcher, and your profile menu.

Breadcrumbs at the top of each page show where you are and let you jump back.

### Step 11. Add your first website

1. Go to **Protect → Websites and Domains**.
2. Select **Add website**.
3. **Step 1 — Domain:** enter your domain (e.g. `portal.example.com`) and the
   **Origin hostname** (e.g. `origin.example.com`). You can use
   **Use sample values** to see the expected format.
4. **Step 2 — Deployment:** choose the **Edge region** and **Environment**
   (production, staging, etc.).
5. **Step 3 — Review:** confirm the details and select **Finish**.
6. The website appears in the list. Open it to see its **Security** view with
   traffic, threats and controls for that site.

> Creating a website stores the domain and origin record. DNS records, TLS
> certificates and live traffic routing are separate operational steps — the
> Review screen states this explicitly. Until DNS is pointed at ShieldX, the
> site shows no live traffic.

### Step 12. Watch traffic and threats

1. **Monitor → Security Overview** — headline counts, trends and recent activity.
2. **Monitor → Traffic Analytics** — requests, blocked traffic and geography.
3. **Monitor → Security Events** — searchable event log; select an event to open
   **Investigation** with full detail.
4. **Monitor → Security Incidents** — open incidents, severity and status.
   - Open an incident to change status, assign an owner, or add notes.
   - **Post-Incident Reports** and **Incident SLA Settings** manage reporting and
     response targets.

### Step 13. Apply protection controls

- **WAF Management** — review rules and open the rule editor to change actions
  and scope.
- **Security Policies** — organisation-wide policy settings.
- **IP Reputation** — check and manage blocked or trusted addresses.
- **Bot Management** — bot categories and challenge behaviour.
- **Threat Intelligence** — indicators and intelligence feeds.
- **API Security** — API endpoints, schema and abuse signals.

Changes you save here take effect for the organization according to your role's
permissions.

### Step 14. Generate and download reports

1. Go to **Operate → Reports**.
2. Choose a tab:
   - **Stored reports** — reports already generated for this organization.
   - **Live exports** — run an export against current data.
3. Select **Generate report**.
4. Fill in:
   - **Report name**
   - **Environment**
   - **Window (days)** — the look-back period
5. Select **Generate** and watch the generation status.
6. When complete, open the report to review it, or download/export it.
7. Use the search and date filters to find older reports in **Report history**.

### Step 15. Manage notifications

1. Select the **bell** in the top bar to see recent notifications, or open
   **Operate → Notifications**.
2. Use **All** and **Unread** tabs.
3. Search by keyword.
4. **Mark as read** on a single item, or **Mark all as read**.
5. **Delete** an item you no longer need (you are asked to confirm).
6. The bell badge always reflects the real unread count.

If your role does not include notification access, the bell shows a short
permission notice instead of failing silently.

### Step 16. Manage your team

1. Go to **Organization → Team**.
2. Review members, their roles, status and last active time.
3. Select **Invite member**, enter an email and role, then send.
4. Manage **Pending invitations**: resend or revoke them.
5. Use the member actions menu to change a role or remove access.
6. Use **Organization → Roles** to review what each role can do.

### Step 17. Connect integrations

1. Go to **Operate → Integrations**.
2. Browse integration records and filter by status (`Needs attention`,
   `Not connected`, connected).
3. Open an integration to add or update its credentials and configuration.
4. Save. Status updates to reflect the connection.

Credentials are stored server-side; the UI only shows masked values.

### Step 18. Review billing

1. Go to **Organization → Billing**.
2. Review your **Subscription**, seat/usage summary and **Invoice history**.
3. Open an invoice to view its line items.

**Important:** ShieldX currently has **no payment provider connected**. Billing
shows real subscription and invoice records from the control plane, but there is
no card checkout, no upgrade/downgrade checkout, and no simulated payment. The
page states this explicitly. Any plan change is handled by your account
administrator until a provider is integrated.

### Step 19. Configure your account and organization

- **Profile** (avatar menu → Profile) — name, password change, active sessions,
  MFA status.
- **Organization → Settings** — organization profile, security contact and
  related settings.
- Use the **organization switcher** in the top bar if you belong to more than one
  organization; the active organization scopes every page.

### Step 20. Get help in the product

- **Help → Documentation** — searchable guide covering getting started, account
  and security, organization and team, dashboard, websites, reports,
  integrations, notifications, billing, platform analytics, FAQs and
  troubleshooting.
- **Monitor → AI Security Analyst** — ask questions about your security data.
- **Executive** pages — business impact, risk posture, compliance and trends for
  leadership reporting.

---

## Roles at a glance

| Role | Typical use |
|---|---|
| **Owner** | Full control, including billing and organization deletion. Can assign any role. |
| **Admin** | Day-to-day administration; cannot assign the Owner role. |
| **Security Manager** | Manages policies, WAF and team-level security operations. |
| **Security Analyst** | Investigates events and incidents, generates reports. |
| **Security Operator** | Operates protection controls and incident response. |
| **Read-only Viewer** | Views dashboards and data without changing anything. |
| **Executive** | Executive dashboards, trends, compliance and business impact. |
| **Billing Manager** | Subscription, invoices and billing information only. |

Super admins (platform staff) additionally see **Platform → Product Analytics**,
which aggregates cross-tenant usage data.

---

## Common tasks — quick reference

| I want to… | Go to |
|---|---|
| See overall security status | Monitor → Security Overview |
| Check if a request was blocked | Monitor → Security Events |
| Investigate a suspicious IP | Protect → IP Reputation, or Monitor → Investigation |
| Block a malicious pattern | Protect → WAF Management |
| Add a new site | Protect → Websites and Domains → Add website |
| Produce a report for management | Operate → Reports → Generate report |
| Invite a colleague | Organization → Team → Invite member |
| Change someone's role | Organization → Team → member actions |
| Connect Slack/SIEM/etc. | Operate → Integrations |
| See invoices | Organization → Billing |
| Find a how-to answer | Help → Documentation |

---

## Troubleshooting

| Symptom | What to do |
|---|---|
| Cannot sign in | Check email is verified; use **Forgot password**; confirm caps lock. |
| "MFA required" | Enrol MFA from onboarding or Profile, then sign in again. |
| Verification email not received | Local environments do not send email — ask your administrator for the link. |
| Empty dashboard | Add a website and point its DNS at ShieldX; data appears once traffic flows. |
| Menu items missing | Your role does not include that permission — ask an owner/admin. |
| A save action fails | The message under the form explains why; fix the field and retry. Network failures show a retry option. |
| Session expired | You are returned to sign in; sign in again and you resume where you were. |
| Page not found | Use the sidebar or global search; invalid URLs open the Not Found page with a way back. |

---

## Known limitations

- **No payment provider** — checkout, plan upgrades and automatic invoicing are
  not available; billing is read-only against real records.
- **No email provider locally** — verification and invitation emails require a
  configured provider; local environments expose tokens instead.
- **No object storage** — evidence/file uploads are not available.
- **Live traffic requires DNS cut-over** — adding a website does not by itself
  route traffic through ShieldX.
- Long lists are capped at 2,000 rows per request; use filters to narrow results.

---

## Getting support

- Start with **Help → Documentation** and the troubleshooting table above.
- For account, access or billing questions, contact your organization Owner or
  Admin.
- For platform issues, contact ShieldX support with the page name, what you
  clicked, and any error message shown.
