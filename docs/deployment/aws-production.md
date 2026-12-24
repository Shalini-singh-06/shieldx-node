# AWS production architecture and runbook

This runbook describes the Phase 14 deployment target. The Terraform in
`infrastructure/aws` has been validated locally but has never been applied to
a real account from this repository, and no live traffic has been sent through
this topology. Review sizing, quotas, cost and DNS before the first apply.

## Topology

```
                       Internet
                          │
                 ┌────────▼─────────┐
                 │  AWS WAF (regional)│  managed rules + per-IP rate limit
                 └────────┬─────────┘
                 ┌────────▼─────────┐
                 │  Public ALB TLS   │  app / api / edge hostnames
                 └───┬──────┬───┬───┘
        app.──────────┘      │   └──────────edge.
        api.─────────────────┘
                          │
        ┌─────────────────▼──────────────────────────────┐
        │  Private subnets (no public IPs)                │
        │  ┌──────────┐ ┌───────────────┐ ┌────────────┐  │
        │  │dashboard │ │ control-api   │ │ gateway    │  │
        │  │ (nginx)  │ │ (NestJS)      │ │ (Go)       │  │
        │  └──────────┘ └───────┬───────┘ └─────┬──────┘  │
        │  ┌──────────┐ ┌───────▼───────┐ ┌─────▼──────┐  │
        │  │ai-service│ │event-processor│ │ADOT sidecar│  │
        │  │(FastAPI) │ │ (Kinesis)     │ │ OTLP→X-Ray │  │
        │  └──────────┘ └───────┬───────┘ └────────────┘  │
        └────────────────────────┼────────────────────────┘
                                 │
        ┌────────────────────────▼────────────────────────┐
        │  Data subnets (no internet route)               │
        │  RDS PostgreSQL 16        ElastiCache Redis 7   │
        │  Kinesis events + DLQ     S3 backups/artifacts  │
        └─────────────────────────────────────────────────┘
```

- Public traffic terminates at the ALB. Host rules route `app.*` to the
  dashboard, `api.*` to the control API and `edge.*` to the customer-facing
  gateway.
- Only the ALB and the application security group can reach ECS tasks. RDS and
  Redis accept connections solely from the application security group.
- AWS API calls from tasks use VPC interface endpoints; S3 uses a gateway
  endpoint. Remaining outbound traffic leaves through NAT gateways.
- Secrets arrive through the ECS Secrets Manager integration. No credential
  appears in a task definition environment variable, image layer or Git.

## Service responsibilities

| Service | Port | Public | Notes |
| --- | --- | --- | --- |
| dashboard | 8080 | via `app.*` | Static nginx build, logs only |
| control-api | 3000 | via `api.*` | NestJS, PostgreSQL + Redis + Kinesis |
| gateway | 8080 | via `edge.*` | Go, customer traffic, Redis policy/counters |
| ai-service | 8000 | no | Internal only, token authenticated |
| event-processor | 3001 | no | One task by design; Kinesis consumer |

## Required AWS inputs

- ACM certificate in the primary region covering all three hostnames.
- Route 53 hosted zone (optional; otherwise create DNS externally).
- Terraform state bucket with versioning and SSE-KMS.
- GitHub repository name for the OIDC trust policy.
- Budget and alarm recipients.

## Deploy runbook

1. Confirm the staging deployment passed and the image tag is the immutable
   git SHA you intend to ship.
2. Approve the `production` GitHub environment deployment.
3. The workflow builds and pushes five images, scans them with Trivy, generates
   SPDX SBOMs, signs them with Cosign keyless OIDC and uploads SBOMs to S3.
4. Terraform registers new task definition revisions and updates each ECS
   service. The ECS circuit breaker is enabled with automatic rollback.
5. The migration task runs Prisma `migrate deploy` with the admin URL from
   Secrets Manager before traffic shifts to the new revision.
6. The workflow waits for all services to reach a completed rollout, then runs
   public smoke tests.
7. On any failure after Terraform updated the services, the rollback step moves
   each service back to its previous task definition revision.

### Manual rollback

```bash
scripts/aws/rollback-service.sh --environment production --service control-api
scripts/aws/wait-for-services.sh --environment production
scripts/aws/smoke-test.sh --api-url ... --app-url ... --gateway-url ...
```

Automatic rollback covers unhealthy tasks. It does **not** undo database
migrations. Prisma migrations are expected to be backward compatible for one
release; if a migration is destructive, use the backup/restore runbook instead
and accept the data loss window explicitly.

### Database migrations

- The migration task uses the admin connection string. The running services
  use `shieldx_app`, which is not a superuser and has no `BYPASSRLS`.
- The `shieldx_app` role must exist before the first control API start. Run
  `scripts/aws/bootstrap-database.sh` once per environment.
- Migration failures stop the pipeline before the smoke test. Services remain
  on the previous revision.

## Security model

- IAM task roles are per service. The control API can write to Kinesis; the
  event processor can consume the stream and write the DLQ; the AI service and
  gateway only publish telemetry; the dashboard has no AWS permissions.
- The GitHub deploy role can push images, register task definitions, update
  services and pass only the ShieldX task roles. It is trusted only for the
  staging branch ref and the protected production environment.
- RDS, Redis, Kinesis and S3 use separate KMS keys or aliases and encryption in
  transit. RDS forces SSL. Redis uses TLS and an AUTH token.
- WAF logs redact `authorization` and `cookie` headers.
- The AI service never receives cloud credentials and is invoked with an
  internal bearer token. External model providers receive redacted data and
  are never granted tools or function calling.

## Monitoring and alerting

CloudWatch alarms cover ALB 5xx, unhealthy targets, p95 target latency, RDS
CPU/storage/connections, Redis CPU/evictions, Kinesis iterator age and ECS
service CPU. Alarms publish to an SNS topic; subscribing additional channels
(PagerDuty, Slack) is an operational follow-up.

X-Ray receives traces from control API, event processor and AI service through
the ADOT sidecar. The gateway and dashboard emit logs and ALB metrics only.

## Limitations that remain after this phase

- **DDoS**: AWS Shield Standard and regional WAF are the only protections
  configured. There is no Shield Advanced, CloudFront, third-party scrubbing
  or upstream provider. A large volumetric attack can still saturate the ALB or
  the account's service quotas.
- **Global edge**: single region, no latency-based routing, no multi-region
  active/active. Users far from the region see higher latency.
- **DNS**: Route 53 records are optional and alias-only. Delegation, DNSSEC and
  external DNS providers are outside this module.
- **Gateway tracing**: the Go gateway has no OTel SDK integration. Per-request
  policy and abuse decisions are visible in logs, not traces.
- **Dashboard tracing**: nginx access logs and ALB metrics only.
- **Event processor scaling**: deliberately one task. Kinesis shard ownership
  is not implemented.
- **Secrets rotation**: manual. There is no Lambda rotation function.
- **WAF tuning**: managed rules are applied in their default action. Validate
  false-positive rates against real traffic before tightening further.
- **Backups**: configured but restore drills must be run by operators; see
  `backup-restore.md`.
