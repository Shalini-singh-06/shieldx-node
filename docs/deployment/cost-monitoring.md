# Cost monitoring

Phase 14 provisions cost guardrails and a tagging standard. The numbers below
are sizing guidance, not quotes or observed spend. Run an AWS Pricing Calculator
estimate and review the first full billing cycle before committing a budget.

## Tagging standard

Every resource inherits these tags from the module (`local.tags`):

| Tag | Value | Use |
| --- | --- | --- |
| `Application` | `shieldx` | Primary cost allocation dimension |
| `Environment` | `staging` / `production` | Separate the two environments |
| `ManagedBy` | `terraform` | Distinguish console drift |
| `Owner` | `shieldx-platform` | Accountability |
| `CostCenter` | `security-platform` | Finance roll-up |

The monthly budget filters on the user-defined cost allocation tag
`Application = shieldx`. **User-defined cost allocation tags must be activated
in the Billing console** (Billing → Cost allocation tags) before they appear in
Cost Explorer and before the budget filter matches anything. Activation is not
managed by Terraform and takes up to 24 hours.

## Budgets and anomaly detection

- **Monthly cost budget** (`aws_budgets_budget.monthly`) scoped to the
  `Application=shieldx` tag.
  - ACTUAL > 80% of the limit → email.
  - FORECASTED > 100% of the limit → email.
  - Default limits: staging `400` USD, production `2500` USD (set in
    `terraform.tfvars` via `budget_limit_usd`).
- **Cost Anomaly Detection** (`aws_ce_anomaly_monitor`, `DIMENSIONAL` by
  service) with a daily subscription that emails when the absolute impact is at
  least 50 USD.

Budgets notify; they do not cap spend. There is no hard stop, because killing a
production security service on a spend threshold is a worse failure than an
overage. Use the budget as an escalation trigger.

## Main cost drivers

| Service | Production shape | Cost behaviour |
| --- | --- | --- |
| NAT Gateways | One per AZ | Fixed hourly + per-GB processing; usually a top item |
| RDS PostgreSQL | Multi-AZ on-demand | Instance hours + storage + backups; Multi-AZ roughly doubles compute |
| ElastiCache Redis | 2 nodes, `cache.r7g.large` | Hourly per node + snapshots |
| ECS/Fargate | 5 services, autoscaled 2–12 | vCPU/GB-seconds; scales with traffic |
| ALB | 1 public | Hourly + LCU; WAF adds request and rule charges |
| Kinesis | On-demand, 48h retention | Per-GB ingest/egress + retention |
| CloudWatch | Logs, alarms, dashboard | Log ingestion dominates; retention drives storage |
| X-Ray / ADOT | Traces from 3 services | Sampling at 10% in production |
| Cross-region replica | Optional DR | Duplicate RDS compute and storage in the DR region |
| Data transfer | NAT egress, cross-AZ, ALB | Hard to predict; watch the first month |

## Levers, in rough order of impact

1. **NAT Gateways** — the highest fixed cost. For low-traffic staging, consider
   a single NAT gateway (change the module's per-AZ NAT selection) and accept the
   availability trade-off. Do not do this in production.
2. **RDS sizing** — right-size after two weeks of Performance Insights. Redis
   and RDS are the largest steady-state compute lines.
3. **Fargate task sizes** — confirm each task's `cpu`/`memory` against real CPU
   and memory metrics; over-provisioned tasks scale and cost more.
4. **CloudWatch log retention** — `log_retention_days` defaults to 30. Lower it
   for noisy debug logs and route security events to a longer-retention log
   group instead.
5. **Trace sampling** — production samples 10% (`OTEL_TRACES_SAMPLER_ARG=0.1`).
   Lower it if trace volume is expensive; keep staging at 100% for debugging.
6. **Non-production scheduling** — the staging module has no automatic
   shutdown. Scaling staging ECS to zero and stopping RDS outside working hours
   is an operator task, not automated here.
7. **DR replica** — enabled for production. Disable it temporarily only with an
   explicit RTO/RPO decision; it is a recovery cost, not waste.

## Review cadence

- **Weekly (during launch):** Cost Explorer by service and by `Environment` tag;
  compare against the previous week.
- **Monthly:** budget vs. actual, anomaly notifications, top five line items.
- **Quarterly:** re-evaluate instance sizes, retention windows and the DR
  replica against the current traffic and RTO/RPO targets.

## Useful queries

```bash
# Month-to-date cost by service for ShieldX (requires activated tags)
aws ce get-cost-and-usage \
  --time-period Start="$(date -u +%Y-%m-01)",End="$(date -u +%Y-%m-%d)" \
  --granularity MONTHLY \
  --metrics UnblendedCost \
  --group-by Type=DIMENSION,Key=SERVICE \
  --filter '{"Tags":{"Key":"Application","Values":["shieldx"]}}'

# Current budget status
aws budgets describe-budgets --account-id "$(aws sts get-caller-identity --query Account --output text)"

# Anomalies in the last 30 days
aws ce get-anomalies \
  --date-interval Start="$(date -u -d '30 days ago' +%Y-%m-%d)",End="$(date -u +%Y-%m-%d)"
```

## Limitations

- No hard spend cap and no automated remediation.
- Staging has no scheduled shutdown; idle resources keep billing.
- The budget filter depends on manual tag activation and only covers resources
  created by this module.
- Data transfer and support-plan costs are not modelled by the alarms and are
  often the largest surprises.
- Cost figures in this document are estimates, not observed production spend.
