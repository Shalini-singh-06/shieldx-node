# Coraza / OWASP CRS scaffold (INACTIVE)

**Status: not enabled. The gateway does not inspect or block traffic in Phase 1.**

This directory reserves the layout for a future Coraza integration. Nothing here is loaded by the
Go gateway today. Do not describe this configuration as an active WAF.

## Planned integration

1. Add the Coraza Go module and build with CGO or the chosen pure-Go engine.
2. Load `coraza.conf` and the CRS rule set at gateway startup.
3. Evaluate requests in the gateway middleware before proxying.
4. Run in detection-only mode first and record rule matches as `SecurityEvent` records.
5. Tune exclusions against real false positives before enabling blocking.

## Rules

- `rules/crs/` — upstream OWASP CRS import target (empty in Phase 1).
- `rules/custom/` — local rules; examples are commented out.
- `test-fixtures/` — benign, clearly labelled payloads for future tests.

## Explicit non-goals for Phase 1

- No request inspection.
- No anomaly scoring.
- No blocking or challenge responses.
- No rule deployment pipeline to the data plane.
