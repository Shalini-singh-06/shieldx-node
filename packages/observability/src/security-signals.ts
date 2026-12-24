/**
 * Phase 15 S-12: stable application-security signal names.
 *
 * Services emit these as the `security_signal` field on structured log lines.
 * CloudWatch log metric filters (see `infrastructure/aws/modules/shieldx/observability.tf`)
 * turn each signal into a custom metric, and the matching alarms page the
 * on-call owner through the existing SNS topic.
 *
 * Keep the values stable: renaming one silently breaks the metric filter.
 */
export const SECURITY_SIGNALS = {
  authFailure: 'auth_failure',
  authLockout: 'auth_lockout',
  wafBlock: 'waf_block',
  challengeUnavailable: 'challenge_unavailable',
  ingest5xx: 'ingest_5xx',
  consumerLag: 'consumer_lag',
} as const;

export type SecuritySignalName = (typeof SECURITY_SIGNALS)[keyof typeof SECURITY_SIGNALS];
