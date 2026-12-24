import { isIP } from 'node:net';

/**
 * Phase 8 address validation shared by the write API and the snapshot builder.
 *
 * The control plane rejects deny entries that intersect infrastructure ranges.
 * The gateway independently exempts the same ranges at runtime, so a bad row
 * that predates this validation still cannot lock operators out.
 */

export type AddressFamily = 4 | 6;

export interface AddressRange {
  family: AddressFamily;
  start: bigint;
  end: bigint;
}

const PROTECTED_VALUES = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '::/128',
  '::1/128',
  'fc00::/7',
  'fe80::/10',
] as const;

const PROTECTED_RANGES: readonly AddressRange[] = PROTECTED_VALUES.map((value) => {
  const range = parseRange(value);
  if (!range) {
    throw new Error(`Invalid built-in protected range ${value}`);
  }
  return range;
});

function ipv4ToBigInt(value: string): bigint | null {
  const parts = value.split('.');
  if (parts.length !== 4) {
    return null;
  }
  let result = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet > 255) {
      return null;
    }
    result = (result << 8n) | BigInt(octet);
  }
  return result;
}

function ipv6ToBigInt(value: string): bigint | null {
  let address = value.trim().toLowerCase();
  if (address.includes('%')) {
    address = address.slice(0, address.indexOf('%'));
  }
  if (address === '') {
    return null;
  }

  // Convert an embedded IPv4 tail (::ffff:192.0.2.1) into two hex groups.
  const lastColon = address.lastIndexOf(':');
  if (lastColon >= 0) {
    const tail = address.slice(lastColon + 1);
    if (isIP(tail) === 4) {
      const numeric = ipv4ToBigInt(tail);
      if (numeric === null) {
        return null;
      }
      const high = (numeric >> 16n).toString(16);
      const low = (numeric & 0xffffn).toString(16);
      address = `${address.slice(0, lastColon + 1)}${high}:${low}`;
    }
  }

  const halves = address.split('::');
  if (halves.length > 2) {
    return null;
  }
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 && missing !== 0) {
    return null;
  }
  if (halves.length === 2 && missing < 1) {
    return null;
  }
  const groups = [
    ...left,
    ...Array.from({ length: halves.length === 2 ? missing : 0 }, () => '0'),
    ...right,
  ];
  if (groups.length !== 8) {
    return null;
  }
  let result = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) {
      return null;
    }
    result = (result << 16n) | BigInt(parseInt(group, 16));
  }
  return result;
}

function prefixMask(family: AddressFamily, prefix: number): bigint {
  const bits = family === 4 ? 32n : 128n;
  if (prefix === 0) {
    return 0n;
  }
  const hostBits = bits - BigInt(prefix);
  return ((1n << bits) - 1n) ^ ((1n << hostBits) - 1n);
}

/** Parses an IP literal or CIDR into an inclusive numeric range. */
export function parseRange(value: string): AddressRange | null {
  const trimmed = value.trim();
  if (trimmed === '') {
    return null;
  }
  const [address = '', prefixRaw, extra] = trimmed.split('/');
  if (extra !== undefined) {
    return null;
  }
  const family = isIP(address);
  if (family !== 4 && family !== 6) {
    return null;
  }
  const bits = family === 4 ? 32 : 128;
  const prefix = prefixRaw === undefined ? bits : Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) {
    return null;
  }
  const numeric =
    family === 4 ? ipv4ToBigInt(address) : ipv6ToBigInt(address);
  if (numeric === null) {
    return null;
  }
  const mask = prefixMask(family, prefix);
  const start = numeric & mask;
  const end = start | ((1n << BigInt(bits)) - 1n ^ mask);
  return { family, start, end };
}

/** Returns a normalized address string, or null when invalid. */
export function normalizeAddress(value: string): string | null {
  const range = parseRange(value);
  if (!range) {
    return null;
  }
  return value.trim().toLowerCase();
}

/** True when a deny value intersects a range that must never be blocked. */
export function overlapsProtectedInfrastructure(value: string): boolean {
  const range = parseRange(value);
  if (!range) {
    return false;
  }
  return PROTECTED_RANGES.some(
    (protectedRange) =>
      protectedRange.family === range.family &&
      range.start <= protectedRange.end &&
      protectedRange.start <= range.end,
  );
}

export const PROTECTED_INFRASTRUCTURE = PROTECTED_VALUES;
