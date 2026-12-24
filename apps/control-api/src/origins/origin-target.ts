import {
  assertAllowedPort,
  assertSafeHostname,
  normalizeHostname,
  UnsafeTargetError,
} from '../onboarding/ssrf';

/**
 * Phase 15 S-06: origin validation must not live in the gateway alone.
 *
 * The control API stores origin targets that other components (gateway policy
 * publishing, AI analysis, reports or a future proxy) may consume. Rejecting
 * loopback, private, link-local and metadata targets at write time keeps unsafe
 * data out of the database, independent of which component reads it next.
 *
 * A private target is only accepted when its hostname appears in the explicit
 * `ORIGIN_ALLOW_PRIVATE_HOSTS` allow-list. Every allowed private write is
 * flagged so callers can record it in the audit trail.
 */

export interface OriginTargetPolicy {
  allowedPorts: readonly number[];
  allowPrivateHosts: ReadonlySet<string>;
}

export interface ValidatedOriginTarget {
  hostname: string;
  port: number;
  /** True only when a private target was explicitly allow-listed. */
  allowlistedPrivateHost: boolean;
}

export function buildOriginTargetPolicy(options: {
  allowedPorts: readonly number[];
  allowPrivateHosts: readonly string[];
}): OriginTargetPolicy {
  return {
    allowedPorts: options.allowedPorts,
    allowPrivateHosts: new Set(options.allowPrivateHosts.map((host) => normalizeHostname(host))),
  };
}

export function validateOriginTarget(
  hostname: string,
  port: number,
  policy: OriginTargetPolicy,
): ValidatedOriginTarget {
  const safePort = assertAllowedPort(port, policy.allowedPorts);
  const normalized = normalizeHostname(hostname);

  try {
    return {
      hostname: assertSafeHostname(normalized),
      port: safePort,
      allowlistedPrivateHost: false,
    };
  } catch (error) {
    if (!(error instanceof UnsafeTargetError)) {
      throw error;
    }
    if (policy.allowPrivateHosts.has(normalized)) {
      return {
        hostname: normalized,
        port: safePort,
        allowlistedPrivateHost: true,
      };
    }
    throw error;
  }
}
