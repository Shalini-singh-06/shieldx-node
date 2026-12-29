# Website Activity Logs

*A plain-language overview for customers.*

---

## What it is

**Activity Logs** is a history of what happened to requests that reached your
ShieldX-protected websites.

For each request you can see when it arrived, which website it belongs to, what
status the response had, how long the response took, and — most importantly —
the action that the connected security source reported for that request.

It answers questions like:

- What traffic hit my site in the last 24 hours?
- Which requests were blocked, and why?
- How fast is my site responding?
- Was a particular request linked to a security incident?

You will find it under **Monitoring → Activity Logs** in the ShieldX dashboard.

---

## What you see in the list

Each row is one request:

| Column | Meaning |
| --- | --- |
| **Timestamp** | When the request arrived, shown in your organization's timezone |
| **Website** | The website that received the request |
| **Response status** | The HTTP status code returned, e.g. 200, 403, 503 |
| **Response time** | How long the response took, in milliseconds |
| **Reported action** | Allowed, Blocked, Reported, or Unknown, as reported by the source |

Click any row to open the full detail.

---

## What you see in the detail view

- **Request ID** — the identifier the source assigned to the request
- **Website** — name and domain
- **Request time and response time** — with the timezone clearly stated
- **Response duration** — measured in milliseconds
- **Response status code**
- **Responding service** — which service produced the response
- **Reported action** — and the reason the source gave for it
- **Data source** — where the record came from
- **Related incident** — a direct link when the request was part of a security incident

If the source did not report something, it is shown as **Not available**.
We never fill in a guess.

---

## How to narrow it down

- **Date range** — last 24 hours, 7 days, 30 days, or 90 days
- **Website** — all websites, or just one
- **Response status** — a specific code such as 403 or 500
- **Reported action** — Allowed, Blocked, Reported, or Unknown
- **Data source** — the connected source that reported the activity
- **Search** — request ID, path, service name, or source

Results are paged. Changing any filter starts again from the first page.

You can also open a single website's page and use the **Activity history** card
there; **View all activity** jumps straight into Activity Logs already filtered
to that website.

---

## An important point about honesty

ShieldX reports what the source said — nothing more.

- A **403** does not automatically mean "blocked". If the source logged the
  request without deciding to block it, the action stays **Reported**.
- **Unknown** means the source did not report an action. We do not infer it from
  the status code.
- A missing value stays missing. It is not replaced with an estimate.

This matters because the log is used to answer "what actually happened?" — so it
must never look more certain than the source really was.

---

## What we do not store

Activity Logs deliberately keeps only short, factual request metadata.

We do **not** store request or response bodies, cookies, authentication
credentials, or payment data. The "reason" shown is the short explanation the
source itself reported.

---

## Good to know

- Activity appears only after a source is connected and reporting. An empty
  screen means no activity has been recorded yet, not that something is broken.
- Older activity is limited by your retention setting.
- Times are shown in your organization's timezone.
- Records are visible only inside your organization. Other customers cannot see
  them, and the database itself enforces that separation.

---

## Questions we get often

**Why is the action "Unknown"?**
The source reported the request but did not say whether it was allowed or
blocked. We show that honestly instead of guessing.

**Why is the response time blank?**
The source did not measure or report a duration for that request.

**I see a status of 200 but the action says Blocked. Is that a bug?**
No. The status and the action come from the source as two separate facts. Trust
the reported action and the reason shown with it.

**Can I see activity for a website I just added?**
Yes, as soon as the source starts reporting requests for it. Until then the
screen stays empty by design.
