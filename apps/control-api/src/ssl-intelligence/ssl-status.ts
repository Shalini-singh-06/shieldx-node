import { SslCertificateChange, SslMonitorStatus } from '@shieldx/database';

export const DEFAULT_WARNING_THRESHOLDS = [30, 14, 7, 1] as const;

const DAY_MS = 86_400_000;

/**
 * Normalizes configurable warning thresholds to a unique, descending list of
 * whole days inside a sane range. An empty list falls back to the defaults so
 * a malformed settings row can never silently disable expiry warnings.
 */
export function normalizeThresholds(values: readonly number[]): number[] {
  const cleaned = [...new Set(values)]
    .filter((value) => Number.isInteger(value) && value >= 1 && value <= 365)
    .sort((a, b) => b - a);
  return cleaned.length > 0 ? cleaned : [...DEFAULT_WARNING_THRESHOLDS];
}

export function remainingDays(validTo: Date, now: Date = new Date()): number {
  // `Math.ceil` of a small negative fraction is `-0`; normalize it so callers
  // never have to distinguish negative zero from zero remaining days.
  return Math.ceil((validTo.getTime() - now.getTime()) / DAY_MS) + 0;
}

export interface CertificateEvaluationInput {
  validTo: Date | null;
  hostnameVerified: boolean;
  chainValid: boolean;
  warningThresholdDays: readonly number[];
  now?: Date;
}

/**
 * Decides the reported status from the actual TLS verification outcome, not
 * just the expiry date. Expiry is checked first because a browser will reject
 * an expired certificate regardless of chain or hostname state.
 */
export function evaluateCertificateStatus(
  input: CertificateEvaluationInput,
): SslMonitorStatus {
  const now = input.now ?? new Date();
  if (!input.validTo) {
    return SslMonitorStatus.INVALID;
  }
  if (input.validTo.getTime() <= now.getTime()) {
    return SslMonitorStatus.EXPIRED;
  }
  if (!input.chainValid) {
    return SslMonitorStatus.CHAIN_INVALID;
  }
  if (!input.hostnameVerified) {
    return SslMonitorStatus.INVALID;
  }
  const days = remainingDays(input.validTo, now);
  const largest = Math.max(...normalizeThresholds(input.warningThresholdDays));
  if (days <= largest) {
    return SslMonitorStatus.EXPIRING_SOON;
  }
  return SslMonitorStatus.VALID;
}

export interface CertificateIdentity {
  fingerprintSha256?: string | null;
  issuer?: string | null;
  subject?: string | null;
  commonName?: string | null;
  validTo?: Date | null;
}

function sameText(a: string | null | undefined, b: string | null | undefined): boolean {
  return (a ?? '').trim().toLowerCase() === (b ?? '').trim().toLowerCase();
}

/**
 * Distinguishes an expected renewal (same subject/issuer, longer validity, new
 * fingerprint) from an unexpected replacement (different issuer or subject, or
 * a certificate that does not extend the previous validity window).
 */
export function detectCertificateChange(
  previous: CertificateIdentity | null | undefined,
  next: CertificateIdentity,
): SslCertificateChange {
  if (!previous || !previous.fingerprintSha256) {
    return SslCertificateChange.FIRST_SEEN;
  }
  if (
    previous.fingerprintSha256 &&
    next.fingerprintSha256 &&
    previous.fingerprintSha256 === next.fingerprintSha256
  ) {
    return SslCertificateChange.NONE;
  }
  const sameIdentity =
    sameText(previous.commonName, next.commonName) &&
    sameText(previous.issuer, next.issuer);
  const extendsValidity =
    previous.validTo != null &&
    next.validTo != null &&
    next.validTo.getTime() > previous.validTo.getTime();
  return sameIdentity && extendsValidity
    ? SslCertificateChange.RENEWAL
    : SslCertificateChange.REPLACEMENT;
}

/**
 * Returns the smallest configured threshold the certificate is inside, i.e.
 * 18 remaining days with [30, 14, 7, 1] returns 30. Used to notify once per
 * threshold crossing rather than on every scheduled sweep.
 */
export function thresholdBucket(
  days: number,
  thresholds: readonly number[],
): number | null {
  if (days < 0) {
    return 0;
  }
  const ascending = [...normalizeThresholds(thresholds)].sort((a, b) => a - b);
  return ascending.find((threshold) => days <= threshold) ?? null;
}

export function isCertificateFailure(status: SslMonitorStatus): boolean {
  return (
    status === SslMonitorStatus.EXPIRED ||
    status === SslMonitorStatus.INVALID ||
    status === SslMonitorStatus.CHAIN_INVALID ||
    status === SslMonitorStatus.EXPIRING_SOON
  );
}

export function isActionableStatus(status: SslMonitorStatus): boolean {
  return (
    status === SslMonitorStatus.EXPIRED ||
    status === SslMonitorStatus.INVALID ||
    status === SslMonitorStatus.CHAIN_INVALID ||
    status === SslMonitorStatus.MONITORING_ERROR
  );
}
