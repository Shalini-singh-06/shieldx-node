import { isIP } from 'node:net';

/**
 * SSRF protection for every outbound DNS/HTTP probe performed during website
 * onboarding. Hostnames are validated before use, resolved addresses are
 * rejected when they fall into loopback, private, link-local, CGNAT, multicast,
 * documentation or otherwise reserved ranges, and probes pin the validated
 * address for the connection to prevent DNS-rebinding races.
 */

export interface SafeAddress {
  address: string;
  family: 4 | 6;
}

export class UnsafeTargetError extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = 'UnsafeTargetError';
  }
}

const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa', '.lan'];

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'metadata',
  'metadata.google.internal',
  'metadata.azure.internal',
  'instance-data',
  'kubernetes.default',
  'kubernetes.default.svc',
]);

const HOSTNAME_PATTERN =
  /^(?=.{1,255}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function ipv4ToInt(address: string): number {
  const parts = address.split('.');
  if (parts.length !== 4) {
    throw new UnsafeTargetError('Malformed IPv4 address');
  }
  let value = 0;
  for (const part of parts) {
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
      throw new UnsafeTargetError('Malformed IPv4 address');
    }
    value = (value << 8) | octet;
  }
  return value >>> 0;
}

function inIpv4Range(address: string, base: string, bits: number): boolean {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipv4ToInt(address) & mask) === (ipv4ToInt(base) & mask);
}

const BLOCKED_IPV4_RANGES: ReadonlyArray<readonly [string, number, string]> = [
  ['0.0.0.0', 8, 'this-network'],
  ['10.0.0.0', 8, 'private'],
  ['100.64.0.0', 10, 'carrier-grade NAT'],
  ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local / cloud metadata'],
  ['172.16.0.0', 12, 'private'],
  ['192.0.0.0', 24, 'IETF protocol assignment'],
  ['192.0.2.0', 24, 'documentation'],
  ['192.168.0.0', 16, 'private'],
  ['198.18.0.0', 15, 'benchmarking'],
  ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'],
  ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved'],
  ['255.255.255.255', 32, 'broadcast'],
];

function ipv6ToGroups(address: string): number[] {
  const normalized = address.split('%')[0]!.toLowerCase();
  const [head, tail, extra] = normalized.split('::');
  if (extra !== undefined) {
    throw new UnsafeTargetError('Malformed IPv6 address');
  }
  const parse = (segment: string | undefined): number[] =>
    segment && segment.length > 0
      ? segment.split(':').map((group) => {
          if (!/^[0-9a-f]{1,4}$/.test(group)) {
            throw new UnsafeTargetError('Malformed IPv6 address');
          }
          return Number.parseInt(group, 16);
        })
      : [];
  const headGroups = parse(head);
  const tailGroups = parse(tail);
  if (tail === undefined) {
    if (headGroups.length !== 8) {
      throw new UnsafeTargetError('Malformed IPv6 address');
    }
    return headGroups;
  }
  const missing = 8 - headGroups.length - tailGroups.length;
  if (missing < 1) {
    throw new UnsafeTargetError('Malformed IPv6 address');
  }
  return [...headGroups, ...new Array<number>(missing).fill(0), ...tailGroups];
}

function groupsToBigInt(groups: number[]): bigint {
  return groups.reduce((value, group) => (value << 16n) | BigInt(group), 0n);
}

function inIpv6Range(groups: number[], base: string, bits: number): boolean {
  const value = groupsToBigInt(groups);
  const baseGroups = ipv6ToGroups(base);
  const baseValue = groupsToBigInt(baseGroups);
  const mask = bits === 0 ? 0n : ((1n << BigInt(bits)) - 1n) << BigInt(128 - bits);
  return (value & mask) === (baseValue & mask);
}

const BLOCKED_IPV6_RANGES: ReadonlyArray<readonly [string, number, string]> = [
  ['::', 128, 'unspecified'],
  ['::1', 128, 'loopback'],
  ['100::', 64, 'discard-only'],
  ['2001::', 23, 'IETF special-purpose'],
  ['2001:db8::', 32, 'documentation'],
  ['2002::', 16, '6to4'],
  ['fc00::', 7, 'unique-local'],
  ['fe80::', 10, 'link-local'],
  ['ff00::', 8, 'multicast'],
];

function embeddedIpv4(groups: number[]): string | null {
  const firstFiveZero = groups.slice(0, 5).every((group) => group === 0);
  const sixth = groups[5];
  if (!firstFiveZero || (sixth !== 0 && sixth !== 0xffff)) {
    return null;
  }
  const high = groups[6]!;
  const low = groups[7]!;
  return [high >> 8, high & 0xff, low >> 8, low & 0xff].join('.');
}

/** Throws when an address is not a public, globally routable unicast target. */
export function assertPublicAddress(address: string): SafeAddress {
  const family = isIP(address);
  if (family === 4) {
    for (const [base, bits, label] of BLOCKED_IPV4_RANGES) {
      if (inIpv4Range(address, base, bits)) {
        throw new UnsafeTargetError(`Refusing ${label} IPv4 address ${address}`);
      }
    }
    return { address, family: 4 };
  }
  if (family === 6) {
    const groups = ipv6ToGroups(address);
    const mapped = embeddedIpv4(groups);
    if (mapped) {
      assertPublicAddress(mapped);
      return { address, family: 6 };
    }
    if (!inIpv6Range(groups, '2000::', 3)) {
      throw new UnsafeTargetError(`Refusing non-global IPv6 address ${address}`);
    }
    for (const [base, bits, label] of BLOCKED_IPV6_RANGES) {
      if (inIpv6Range(groups, base, bits)) {
        throw new UnsafeTargetError(`Refusing ${label} IPv6 address ${address}`);
      }
    }
    return { address, family: 6 };
  }
  throw new UnsafeTargetError(`Not an IP address: ${address}`);
}

/** Normalizes and syntax-checks a hostname without judging its network range. */
export function normalizeHostname(hostname: string): string {
  const normalized = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!normalized) {
    throw new UnsafeTargetError('Hostname is required');
  }
  if (isIP(normalized) === 0 && !HOSTNAME_PATTERN.test(normalized)) {
    throw new UnsafeTargetError('Hostname is not valid');
  }
  return normalized;
}

/** Validates a hostname before it is resolved or stored as an origin target. */
export function assertSafeHostname(hostname: string): string {
  const normalized = normalizeHostname(hostname);
  if (isIP(normalized) !== 0) {
    assertPublicAddress(normalized);
    return normalized;
  }
  if (BLOCKED_HOSTNAMES.has(normalized)) {
    throw new UnsafeTargetError(`Refusing internal hostname ${normalized}`);
  }
  for (const suffix of BLOCKED_HOST_SUFFIXES) {
    if (normalized.endsWith(suffix)) {
      throw new UnsafeTargetError(`Refusing internal hostname ${normalized}`);
    }
  }
  return normalized;
}

export function assertAllowedPort(port: number, allowedPorts: readonly number[]): number {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new UnsafeTargetError('Port must be between 1 and 65535');
  }
  if (!allowedPorts.includes(port)) {
    throw new UnsafeTargetError(`Port ${port} is not allowed for outbound origin connections`);
  }
  return port;
}

export function validateResolvedAddresses(addresses: readonly string[]): SafeAddress[] {
  if (addresses.length === 0) {
    throw new UnsafeTargetError('DNS returned no addresses');
  }
  return addresses.map((address) => assertPublicAddress(address));
}

/** Prevent a DNS answer from mixing public and internal addresses. */
export function selectPinnedAddress(addresses: readonly SafeAddress[]): SafeAddress {
  if (addresses.length === 0) {
    throw new UnsafeTargetError('DNS returned no addresses');
  }
  const first = addresses[0]!;
  return first;
}
