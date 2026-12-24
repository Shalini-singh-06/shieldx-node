# Phase 15 — Known Vulnerabilities Register

**Snapshot date:** 2026-12-22
**Sources:** `npm audit --omit=dev`, `npm ls --all`, source review, local penetration test, static Terraform/CI review.
**Status:** Open items remain. This register must be reviewed at every release until closed.

> Severity values are the ones reported by the npm advisory database. No CVSS score is invented where the advisory did not provide one.

---

## 1. Dependency advisories (`npm audit`)

`npm audit --omit=dev` summary: **4 high advisories** (after the S-10 remediation); all four are in the Prisma CLI chain (`prisma` → `@prisma/config` → `effect` / `deepmerge-ts`), which is not loaded by any running service.

### 1.1 Runtime packages (present in the control API process)

| ID | Package | Installed | Advisory | Severity | Reachability | Treatment |
| --- | --- | --- | --- | --- | --- | --- |
| DEP-01 | `js-yaml` | 5.5.0 (nested under `@nestjs/swagger@11.4.8`; was 4.1.0) | Prototype pollution in `merge` (`<<`); quadratic-complexity DoS via aliases | High | Swagger parses YAML only when loading/merging a spec. The control API serves a generated spec and does not accept user YAML. Low practical exploitability, but the copy is runtime-present. | **Resolved (S-10):** `@nestjs/swagger` upgraded to 11.4.8, which pins patched nested copies (`js-yaml@5.5.0`, `lodash@4.18.1`, `path-to-regexp@8.4.2`). Docs generation and the full test suite pass. |
| DEP-02 | `lodash` | 4.18.1 (nested under `@nestjs/swagger@11.4.8`; was 4.17.21) | Code injection via `_.template` import names; prototype pollution in `unset`/`omit`/`pullAt` | High | Only reachable if attacker-controlled data reaches those lodash functions. No such flow was found in the control API. | **Resolved (S-10):** `@nestjs/swagger` now depends on `lodash@4.18.1`. |
| DEP-03 | `path-to-regexp` | 8.4.2 (nested under `@nestjs/swagger@11.4.8`; was 8.2.0) | DoS via sequential optional groups and multiple wildcards | High | Swagger builds documentation paths from static decorators, not user input. ReDoS requires attacker control of the pattern. | **Resolved (S-10):** `@nestjs/swagger` now depends on `path-to-regexp@8.4.2`. |
| DEP-04 | `@nestjs/swagger` | 11.4.8 (direct; was 11.2.0) | Aggregates DEP-01..03 | High | Development/docs surface; see S-02. | **Resolved (S-10):** upgraded to 11.4.8; docs stay disabled in production via `ENABLE_API_DOCS` (S-02). |

### 1.2 Build/CLI-only packages

| ID | Package | Installed | Advisory | Severity | Reachability | Treatment |
| --- | --- | --- | --- | --- | --- | --- |
| DEP-05 | `prisma` | 6.19.3 (direct dev dependency) | Withdrawn/affected release range; pulls vulnerable `@prisma/config` | High | CLI used for `generate`/`migrate` in CI and developer machines. Not imported by any service at runtime. | **Accepted risk (S-10)** until the Prisma 7 client migration is scheduled. See the risk acceptance in §5. |
| DEP-06 | `deepmerge-ts` | 7.1.5 | Stack exhaustion on recursive object graphs | High | Only invoked by the Prisma CLI config loader with repository-controlled input. | Covered by the DEP-05 acceptance. |
| DEP-07 | `effect` | 3.21.0 | ReDoS in `Schema.TemplateLiteral` compiled regex | High | Prisma CLI config parsing of repository-controlled schema. | Covered by the DEP-05 acceptance. |

**S-10 evidence for the CLI-only claim (2026-12-22):** Prisma 7 removes `datasource.url` from `schema.prisma` and requires a config file plus driver adapters, so the CLI upgrade is a separate migration. `node -e "require('@prisma/client')"` loads **no** `@prisma/config`, `effect` or `deepmerge-ts` modules, and `apps/control-api/dist` plus `packages/database/dist` contain no references to them. The exposure requires a developer or CI job to run `prisma` against an attacker-controlled schema/config, which the release process forbids.

### 1.3 Moderate advisories

The remaining advisories outside the production-only view are transitive in test/build tooling (Jest, ESLint, Nest CLI and their parsers, plus `parse5`). They are not present in the production runtime image and are tracked but not release-blocking on their own. Re-run `npm audit --omit=dev` after every dependency change; the gate is **zero high/critical in runtime-loaded dependencies**.

### 1.4 Verification steps

```bash
npm audit --omit=dev
npm ls js-yaml lodash path-to-regexp --all
npm run build   # workspace
npm test --workspace @shieldx/control-api
```

Acceptance: no high/critical advisory on a package that is loaded by a running service, or a signed exception with compensating control and expiry date.

---

## 2. Application-level findings

These are not dependency CVEs; they are confirmed product weaknesses. Full detail is in the [Security Audit Report](./phase15-security-audit.md).

| ID | Severity | Vulnerability | Exploit precondition | Status |
| --- | --- | --- | --- | --- |
| APP-01 | Critical | Internal gateway routes reachable with `Host: 127.0.0.1`/`localhost`/`gateway`; `/internal/waf/test` unauthenticated | Ability to control `Host` through the public listener | Fixed locally (internal token, fail closed); verify in staging |
| APP-02 | High | Swagger UI + OpenAPI JSON exposed unconditionally | Network access to control API | Fixed locally (`ENABLE_API_DOCS` opt-in, default off); block `/api/docs*` at ALB |
| APP-03 | High | No global control-API rate limit | Network access | Fixed locally (global limiter, 429 + `Retry-After`); staging load test pending |
| APP-04 | High | Event processor exits on Redis loss | Redis disruption | Fixed locally (`error` listener, reconnect retry) |
| APP-05 | Medium | Ingest 500 instead of 503 during dependency outage | Redis disruption | Fixed locally (503 + `Retry-After`) |
| APP-06 | Medium | Private/link-local origins accepted by control API | Authenticated origin-write permission | Fixed locally (write-time SSRF validation + explicit allow-list) |
| APP-07 | Medium | Abuse challenge fails open without secret | Missing production secret | Fixed locally (non-dev startup fails without secret; alarm) |
| APP-08 | Medium | Abuse identity derived from spoofable `X-Forwarded-For` | Direct access to gateway or wrong trusted CIDR | Fixed locally (explicit trusted proxies required); verify in AWS |
| APP-09 | Medium | Redis Streams recovery throughput collapse (~0.1–0.7 events/s) | Backlog / crash recovery | Fixed locally (dedicated read connection; 1,000-event backlog ~182 events/s) |
| APP-10 | Low | Ingest rate limits count batches, not events | Authenticated gateway token | Fixed locally (limits count events per minute) |
| APP-11 | Info | No application-security alerting for lag, lockouts, fail-open, 5xx | — | Fixed locally (6 `security_signal`s + CloudWatch filters/alarms); SNS delivery unverified |

---

## 3. Container and infrastructure vulnerabilities

**UNVERIFIED.** The Docker daemon was not running (`/var/run/docker.sock` absent), and `trivy`, `syft`, `cosign` were not installed, so no image was built or scanned locally. The repository's CI (`.github/workflows`) is configured to run Trivy, Syft and keyless Cosign signing on build. Until a pipeline run is inspected:

- Base-image CVEs are unknown.
- SBOM contents and signature verification are unproven.
- Admission control that rejects unsigned images is unproven.

Minimum acceptance before production: Trivy `HIGH,CRITICAL` gate passes or exceptions are documented; SBOM attached to the release; signature verified from the deploying role; base images rebuilt on a schedule.

---

## 4. Secret and configuration exposure

| Check | Result |
| --- | --- |
| AWS access keys (`AKIA…`, secret patterns) | None found |
| Private keys (`BEGIN … PRIVATE KEY`) | None found |
| OpenAI / GitHub / Slack tokens | None found |
| `.env` committed | No; only `.env.example` |
| Frontend cloud credentials | None; only `VITE_*` values are embedded |
| Local Redis authentication | Disabled (development only); production uses AUTH + TLS |
| Local database password | Development-only values; production from Secrets Manager |
| Default ingest token | `dev-only-insecure-event-ingest-token-change-me` is the local default and **must** be replaced in production |
| Default AI provider | Deterministic local rules, `simulated=true`; no external calls with raw tenant data |

---

## 5. Risk acceptance template

Any item not fixed before launch must be recorded here with an owner and expiry.

```markdown
| ID | Risk | Compensating control | Owner | Expires | Approval |
| --- | --- | --- | --- | --- | --- |
| DEP-05..07 | High `npm audit` findings in the Prisma 6 CLI chain (`prisma` → `@prisma/config` → `effect@3.21.0`, `deepmerge-ts@7.1.5`) | CLI-only: no service imports `@prisma/config`/`effect`/`deepmerge-ts` (verified via `require('@prisma/client')` module cache and built `dist` greps). Migrations run only from trusted CI with repository-controlled schemas. Prisma 7 migration tracked; re-check at expiry. | Platform owner | 2027-03-31 | Pending written sign-off |
```

No risk acceptance has been signed for APP-01 through APP-09. **They are release blockers, not accepted risks.**

---

## 6. Review cadence

- Every pull request: dependency diff review, `npm audit --omit=dev`.
- Weekly: Dependabot/CI audit report triage.
- Every release: re-run the penetration test checklist for S-01..S-09; verify image signatures and SBOM.
- Quarterly: full external penetration test and DR restore drill.
