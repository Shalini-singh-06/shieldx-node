# Phase 15 — Penetration Test Report

**Target:** ShieldX local deployment (control API `:3000`, gateway `:8080`, event processor `:3001`, dashboard build, demo origin `:9001`).
**Date:** 2026-12-21
**Tester:** Automated agent-assisted assessment (grey-box: source available).
**Result:** No tenant-data compromise, no authentication bypass, no SQL injection and no cross-site scripting execution were achieved. One critical exposure and two high availability defects were confirmed. Production readiness withheld.

---

## 1. Rules of engagement and limits

- Testing was performed only against services on the local host and test data created for this engagement.
- No AWS account, public DNS, or third-party systems were touched.
- Docker, Go compiler, `trivy`, `gitleaks`, `semgrep`, `pip-audit`, `ab`, `wrk`, `hey` were unavailable. Compensating static review and the available tools were used.
- Gateway binary was a prebuilt artifact; gateway source was reviewed but not recompiled.
- Tests did not attempt destructive database operations beyond controlled outage/restart drills.

### Test bed

| Component | Detail |
| --- | --- |
| Control API | NestJS, `http://127.0.0.1:3000`, `/api` prefix |
| Gateway | Go, `http://127.0.0.1:8080`, policy for `demo.localhost` |
| Event processor | `http://127.0.0.1:3001`, Redis Streams driver, PostgreSQL store |
| Origin | Go test origin `http://127.0.0.1:9001` |
| PostgreSQL | 16.16 on `:55432`, database `shieldx_test` |
| Redis | 7.4.2 on `:6379` |
| Tenants | Org A `1111…`, Org B `3333…`; users `priya.raman@shieldx.demo`, `bob.tenant-b@shieldx.demo` |

---

## 2. Summary of results

| Category | Cases | Pass | Fail | Notes |
| --- | --- | --- | --- | --- |
| Authentication | 9 | 9 | 0 | Lockout, enumeration, session, revocation, MFA |
| Authorization / tenancy | 8 | 8 | 0 | Cross-tenant read/write, RBAC, malformed IDs |
| Injection | 6 | 6 | 0 | SQLi parameterised; stored XSS not executable |
| Gateway / WAF | 18 | 16 | 2 | Internal listener exposure; challenge fail-open |
| Abuse / rate limits | 5 | 3 | 2 | No global API limit; XFF trust |
| SSRF | 4 | 3 | 1 (defense-in-depth) | Gateway blocked; control API accepted private hosts |
| Event pipeline | 4 | 3 | 1 | Processor crash on Redis loss |
| Transport / CORS | 4 | 4 | 0 | No evil-origin ACAO |
| **Total** | **58** | **52** | **6** | Severity in §5 |

---

## 3. Test cases and evidence

### 3.1 Authentication

| ID | Test | Expected | Observed | Result |
| --- | --- | --- | --- | --- |
| PT-A01 | Valid login | 200 + session cookie | 200, `HttpOnly`, `SameSite` cookie set | PASS |
| PT-A02 | Wrong password | 401 | 401 | PASS |
| PT-A03 | Unknown email | Same 401 as wrong password | 401, identical body shape | PASS |
| PT-A04 | Per-email lockout | 429 after 5 failures | 5th+ → 429, unaffected by rotating `X-Forwarded-For` | PASS |
| PT-A05 | IP throttle | 429 under burst | 60 rapid failures: 23×401, 37×429 | PASS |
| PT-A06 | `/auth/me` without session | 401 | 401 | PASS |
| PT-A07 | CSRF missing / invalid / cross-session | 403 | 403 in all three cases | PASS |
| PT-A08 | Logout and server-side revocation | Session unusable | 401 after both | PASS |
| PT-A09 | MFA enrollment + challenge | Access gated until TOTP | Enrollment, challenge, TOTP verify, gated route succeeded only after verify | PASS |

### 3.2 Authorization and tenancy

| ID | Test | Expected | Observed | Result |
| --- | --- | --- | --- | --- |
| PT-Z01 | Org A reads Org B website | 403 | 403 | PASS |
| PT-Z02 | Org B reads Org A website | 403 | 403 | PASS |
| PT-Z03 | Org B member writes Org A origin | 403 | 403 | PASS |
| PT-Z04 | Non-privileged role writes origins | 403 | 403 | PASS |
| PT-Z05 | Privileged role without MFA | Blocked | Blocked | PASS |
| PT-Z06 | Malformed UUID in path | 400/404, no 500 | 403/404 | PASS |
| PT-Z07 | RLS context after request | Tenant context reset | Forced RLS active; no cross-tenant rows | PASS |
| PT-Z08 | Tenant B lists its own data | 200 only B rows | 200, only B rows | PASS |

### 3.3 Injection

| ID | Test | Payload / method | Observed | Result |
| --- | --- | --- | --- | --- |
| PT-I01 | SQLi in search | `' OR 1=1--`, time-based `pg_sleep` | Parameterised; 35–38 ms, no delay, no DB error | PASS |
| PT-I02 | SQLi in analytics filters | Quote/comment variants | No error, same latency | PASS |
| PT-I03 | SQLi in member filters | UUID/text mixes | Rejected safely | PASS |
| PT-I04 | Stored XSS in notification title/body | `<img src=x onerror=alert(1)>`, `<script>` | Stored as text; no `dangerouslySetInnerHTML`, `innerHTML` or `eval` sink | PASS |
| PT-I05 | Reflected XSS via query | Encoded script in `q` | Rendered escaped by React | PASS |
| PT-I06 | Template/header injection | CRLF in metadata | Rejected/escaped; no header split | PASS |

### 3.4 Gateway and WAF

| ID | Test | Observed | Result |
| --- | --- | --- | --- |
| PT-G01 | Unknown host | 404 | PASS |
| PT-G02 | WAF SQLi (`UNION SELECT`, `pg_sleep`) | 403 | PASS |
| PT-G03 | WAF XSS (`<script>`) | 403 | PASS |
| PT-G04 | Path traversal (`/../../etc/passwd`) | 400 | PASS |
| PT-G05 | Absolute-form request URI | 400 | PASS |
| PT-G06 | Duplicate `Host` | 403 | PASS |
| PT-G07 | `Content-Length` + `Transfer-Encoding` | One request forwarded, `Content-Length: 0` | PASS |
| PT-G08 | Duplicate `Content-Length` | 400 | PASS |
| PT-G09 | Obfuscated `Transfer-Encoding` | 501 | PASS |
| PT-G10 | Oversized body | 413 | PASS |
| PT-G11 | Host case / port / trailing dot | Normalised to correct policy | PASS |
| PT-G12 | `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL` | Ignored | PASS |
| PT-G13 | Benign SQL-like text `SELECT the best plan` | 200 | PASS |
| PT-G14 | Benign apostrophe `O'Brien` | 200 | PASS |
| PT-G15 | Benign angle brackets `<b>bold</b>` | 200 | PASS |
| PT-G16 | Benign JSON / redirect / `+` / `>` payloads | 200 | PASS |
| PT-G17 | Internal listener via `Host: 127.0.0.1` | `/healthz` 200; `POST /internal/waf/test` unauthenticated | **FAIL (S-01)** |
| PT-G18 | Abuse CHALLENGE with secret unset | 200 + `X-ShieldX-Abuse-Action: challenge_unavailable` | **FAIL (S-07)** |

### 3.5 Rate limiting and abuse

| ID | Test | Observed | Result |
| --- | --- | --- | --- |
| PT-R01 | Login burst abuse | Per-email lockout + IP throttle engaged | PASS |
| PT-R02 | Global control-API burst (300 concurrent `/docs-json`) | 300×200; no limit | **FAIL (S-03)** |
| PT-R03 | Rotating `X-Forwarded-For` against `/login` | Each synthetic IP counted separately; 40×200 with challenge fail-open | **FAIL (S-08)** |
| PT-R04 | Ingest without token / bad token | 401 | PASS |
| PT-R05 | Ingest over batch size / unknown tenant | 4xx | PASS |

### 3.6 SSRF and DNS rebinding

| ID | Test | Observed | Result |
| --- | --- | --- | --- |
| PT-S01 | Create origin `169.254.169.254` at control API | 201 accepted | **FAIL (defense-in-depth, S-06)** |
| PT-S02 | Same for `127.0.0.1`, `10.0.0.5`, `0.0.0.0`, metadata names | 201 accepted | **FAIL (S-06)** |
| PT-S03 | Gateway with `GATEWAY_ALLOW_PRIVATE_ORIGINS=false` | `unsafe network target: link-local or multicast address`; policy rejected | PASS |
| PT-S04 | Gateway DNS rebinding guard | Netguard resolves and pins validated addresses; code reviewed, no live resolver attack | REVIEWED |

The seven test origins were deleted after the test; `origin_servers` returned to its original single row.

### 3.7 CORS and transport

| ID | Test | Observed | Result |
| --- | --- | --- | --- |
| PT-C01 | Preflight from `https://evil.example` | 204 without `Access-Control-Allow-Origin` | PASS |
| PT-C02 | Simple request with evil `Origin` | No ACAO header; browser blocks | PASS |
| PT-C03 | Security headers | CSP, HSTS, nosniff, frame-ancestors present | PASS |
| PT-C04 | Cookie flags | HttpOnly, SameSite enforced; Secure requires production HTTPS | PASS |

### 3.8 Event pipeline and resilience

| ID | Test | Observed | Result |
| --- | --- | --- | --- |
| PT-E01 | Ingest valid batch | 202; persisted end-to-end | PASS |
| PT-E02 | Duplicate batch | `accepted:0, duplicates:1` | PASS |
| PT-E03 | Redis outage → ingest | 500 `INTERNAL_ERROR` (should be 503) | **FAIL (S-05)** |
| PT-E04 | Redis outage → processor | Process crashed with unhandled `MaxRetriesPerRequestError` | **FAIL (S-04)** |
| PT-E05 | Gateway with Redis down | 200 from cached policy, readiness 503 | PASS |
| PT-E06 | Control plane down | Gateway `/api/*` → 502 `upstream_unavailable` | PASS |
| PT-E07 | AI service down | `/readyz` 200, status `degraded` (optional dependency) | PASS |

---

## 4. Attack chains attempted

1. **Tenant B → Tenant A data.** Attempted direct IDs, list endpoints, and writes after reusing a valid session. All returned 403/404; RLS and membership checks held.
2. **Metadata SSRF via origin creation.** The control API accepted the host, but the gateway policy validator refused it. No request ever reached `169.254.169.254`. Chain failed at the second gate; still logged as a hardening gap.
3. **Challenge bypass.** With the secret unset, the gateway intentionally fails open. This is not a bypass of a working control; it is a configuration-dependent disablement.
4. **Smuggling to internal routes.** Duplicate/ambiguous framing was rejected or normalised to a single request; internal routes were reached only through the `Host` issue (S-01), not through desync.
5. **Rate-limit evasion via `X-Forwarded-For`.** Works when the attacker can supply the header directly to the gateway. In the target topology the ALB overwrites/appends and the trusted range should exclude clients, so this is a deployment-conditioned risk.

---

## 5. Findings

| ID | Severity | Title |
| --- | --- | --- |
| PT-G17 / S-01 | Critical | Internal gateway endpoints on the public listener |
| PT-R02 / S-03 | High | No global control-API rate limit |
| PT-E04 / S-04 | High | Event processor crashes on Redis loss |
| PT-E03 / S-05 | Medium | Ingest returns 500 on dependency outage |
| PT-S01/S02 / S-06 | Medium | Origin hostname validation only at the gateway |
| PT-G18 / S-07 | Medium | Abuse challenge fails open without secret |
| PT-R03 / S-08 | Medium | Forwarded-header-dependent abuse counters |
| — / S-09 | Medium | Event recovery throughput collapse |
| PT-R05 / S-11 | Low | Ingest limits count batches, not events |

Full descriptions and remediation are in the [Security Audit Report](./phase15-security-audit.md).

---

## 6. Cleanup and state after testing

- Seven malicious test origins deleted; `origin_servers` back to one legitimate row.
- Test organisations/users untouched; tenant B test user has MFA enabled (TOTP secret held by the tester).
- Benchmark and synthetic events removed from PostgreSQL and the Redis stream was reset after the throughput test.
- Gateway, control API, event processor and Redis left running for further verification.

---

## 7. Limitations and retest requirements

This engagement cannot certify the AWS deployment. The following must be repeated in staging with real infrastructure:

- ALB host rules and WAF managed rules (including the S-01 `Host` path).
- IAM least privilege and Secrets Manager access from each task role.
- RDS/ElastiCache failover and restore.
- Container image scan, SBOM verification and signature admission.
- Kinesis consumer behaviour, shard scaling and lag alarms.
- External network SSRF/DNS-rebinding testing from an attacker-controlled host.

**Retest gate:** all Critical/High items closed and verified, dependency audit clean or formally excepted, and a staging load test at expected peak with the event consumer keeping lag bounded.
