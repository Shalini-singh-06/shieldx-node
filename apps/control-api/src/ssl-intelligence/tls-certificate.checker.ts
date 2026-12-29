import { X509Certificate } from 'node:crypto';
import { promises as dns } from 'node:dns';
import tls from 'node:tls';
import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { SslMonitorStatus } from '@shieldx/database';
import { evaluateCertificateStatus, remainingDays } from './ssl-status';

export interface CheckChainEntry {
  subject: string | null;
  issuer: string | null;
  commonName: string | null;
  validFrom: string | null;
  validTo: string | null;
  isCA: boolean;
  selfSigned: boolean;
  trustedRoot: boolean;
  fingerprintSha256: string | null;
}

export interface CheckedCertificate {
  subject: string | null;
  issuer: string | null;
  commonName: string | null;
  sans: string[];
  serialNumber: string | null;
  fingerprintSha256: string | null;
  signatureAlgorithm: string | null;
  publicKeyAlgorithm: string | null;
  publicKeyBits: number | null;
  validFrom: Date;
  validTo: Date;
  remainingDays: number;
}

export interface TlsCheckOutcome {
  status: SslMonitorStatus;
  errorCode: string | null;
  errorMessage: string | null;
  durationMs: number;
  resolvedAddresses: string[];
  certificate: CheckedCertificate | null;
  tlsVersion: string | null;
  cipherName: string | null;
  hostnameVerified: boolean;
  chainValid: boolean;
  trustError: string | null;
  chain: CheckChainEntry[];
}

export interface TlsCheckOverrides {
  /** Test-only: connect to this address while validating against hostname. */
  addressOverride?: string;
  /** Test-only: override the TLS server name / hostname check target. */
  servername?: string;
  timeoutMs?: number;
  /** Organization-configured warning thresholds used for EXPIRING_SOON. */
  warningThresholdDays?: number[];
}

class CheckFailure extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'CheckFailure';
  }
}

function readLength(buffer: Buffer, offset: number): { length: number; next: number } {
  const first = buffer[offset];
  if (first === undefined) throw new Error('truncated DER length');
  if (first < 0x80) {
    return { length: first, next: offset + 1 };
  }
  const bytes = first & 0x7f;
  let length = 0;
  for (let index = 0; index < bytes; index += 1) {
    const byte = buffer[offset + 1 + index];
    if (byte === undefined) throw new Error('truncated DER length');
    length = (length << 8) | byte;
  }
  return { length, next: offset + 1 + bytes };
}

function readElement(
  buffer: Buffer,
  offset: number,
): { tag: number; contentStart: number; end: number } {
  const tag = buffer[offset];
  if (tag === undefined) throw new Error('truncated DER element');
  const { length, next } = readLength(buffer, offset + 1);
  return { tag, contentStart: next, end: next + length };
}

function children(
  buffer: Buffer,
  start: number,
  end: number,
): Array<{ tag: number; contentStart: number; end: number }> {
  const result: Array<{ tag: number; contentStart: number; end: number }> = [];
  let offset = start;
  while (offset < end) {
    const element = readElement(buffer, offset);
    result.push(element);
    offset = element.end;
  }
  return result;
}

function decodeOid(buffer: Buffer): string {
  if (buffer.length === 0) return '';
  const first = buffer[0]!;
  const parts = [Math.floor(first / 40), first % 40];
  let value = 0;
  for (let index = 1; index < buffer.length; index += 1) {
    const byte = buffer[index]!;
    value = (value << 7) | (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

const SIGNATURE_ALGORITHMS: Record<string, string> = {
  '1.2.840.113549.1.1.4': 'MD5 with RSA',
  '1.2.840.113549.1.1.5': 'SHA-1 with RSA',
  '1.2.840.113549.1.1.11': 'SHA-256 with RSA',
  '1.2.840.113549.1.1.12': 'SHA-384 with RSA',
  '1.2.840.113549.1.1.13': 'SHA-512 with RSA',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.10045.4.3.2': 'ECDSA with SHA-256',
  '1.2.840.10045.4.3.3': 'ECDSA with SHA-384',
  '1.2.840.10045.4.3.4': 'ECDSA with SHA-512',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
};

/**
 * Reads the signatureAlgorithm AlgorithmIdentifier from the outer Certificate
 * SEQUENCE. Node's X509Certificate does not expose the algorithm name, so this
 * walks only the public DER structure of the certificate the server presented.
 */
export function signatureAlgorithmOf(raw: Buffer): string | null {
  try {
    const outer = readElement(raw, 0);
    if (outer.tag !== 0x30) return null;
    const certificate = children(raw, outer.contentStart, outer.end);
    const signature = certificate[1];
    if (!signature || signature.tag !== 0x30) return null;
    const algorithm = children(raw, signature.contentStart, signature.end);
    const oidElement = algorithm[0];
    if (!oidElement || oidElement.tag !== 0x06) return null;
    const oid = decodeOid(
      raw.subarray(oidElement.contentStart, oidElement.end),
    );
    return SIGNATURE_ALGORITHMS[oid] ?? oid;
  } catch {
    return null;
  }
}

function textValue(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (Array.isArray(value) && typeof value[0] === 'string') return value[0];
  return null;
}

function nameRecord(value: unknown): Record<string, unknown> | null {
  if (!value) return null;
  if (typeof value === 'object') return value as Record<string, unknown>;
  if (typeof value !== 'string') return null;
  // Node releases differ: `X509Certificate.subject` is an object on some
  // versions and a formatted string (for example `CN=example.com, O=Acme`) on
  // others. Parse the string form so CN/subject/issuer are always available.
  const record: Record<string, string> = {};
  for (const part of value.split(/,\s*(?=[A-Za-z][A-Za-z0-9]*=)/)) {
    const index = part.indexOf('=');
    if (index > 0) {
      record[part.slice(0, index).trim()] = part.slice(index + 1).trim();
    }
  }
  return Object.keys(record).length > 0 ? record : null;
}

function formatName(name: Record<string, unknown> | undefined | null): string | null {
  if (!name) return null;
  const entries = Object.entries(name);
  if (entries.length === 0) return null;
  return entries
    .map(([key, value]) => `${key}=${Array.isArray(value) ? value.join('+') : String(value)}`)
    .join(', ');
}

function parseSans(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(', ')
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function keyBits(type: string | undefined, details: Record<string, unknown> | undefined): number | null {
  if (type === 'rsa' || type === 'rsa-pss') {
    return typeof details?.modulusLength === 'number' ? details.modulusLength : null;
  }
  if (type === 'ec') {
    const curve = typeof details?.namedCurve === 'string' ? details.namedCurve : '';
    const curves: Record<string, number> = {
      prime256v1: 256,
      secp256r1: 256,
      secp384r1: 384,
      secp521r1: 521,
      secp256k1: 256,
    };
    return curves[curve] ?? null;
  }
  if (type === 'ed25519') return 256;
  if (type === 'ed448') return 456;
  return null;
}

function keyAlgorithm(type: string | undefined): string | null {
  if (!type) return null;
  const labels: Record<string, string> = {
    rsa: 'RSA',
    'rsa-pss': 'RSA-PSS',
    ec: 'ECDSA',
    ed25519: 'Ed25519',
    ed448: 'Ed448',
    dsa: 'DSA',
  };
  return labels[type] ?? type.toUpperCase();
}

function trustedRootFingerprints(): Set<string> {
  const roots = new Set<string>();
  for (const pem of tls.rootCertificates) {
    try {
      roots.add(new X509Certificate(pem).fingerprint256);
    } catch {
      // Ignore a root that this Node build cannot parse.
    }
  }
  return roots;
}

function mapNetworkError(error: NodeJS.ErrnoException): CheckFailure {
  const code = error.code ?? '';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN' || code === 'EAI_FAIL') {
    return new CheckFailure('DNS_FAILURE', 'DNS resolution failed for this hostname');
  }
  if (code === 'ETIMEDOUT' || code === 'ESOCKETTIMEDOUT') {
    return new CheckFailure('TIMEOUT', 'The TLS connection timed out');
  }
  if (code === 'ECONNREFUSED') {
    return new CheckFailure('CONNECTION_REFUSED', 'The host refused the TLS connection');
  }
  if (code === 'ECONNRESET') {
    return new CheckFailure('CONNECTION_RESET', 'The connection was reset during the TLS handshake');
  }
  if (code.startsWith('ERR_TLS') || code === 'EPROTO' || code.startsWith('ERR_SSL')) {
    return new CheckFailure('TLS_HANDSHAKE_FAILED', error.message || 'The TLS handshake failed');
  }
  return new CheckFailure('NETWORK_ERROR', error.message || 'The TLS check failed');
}

function failure(
  code: string,
  message: string,
  started: number,
  addresses: string[] = [],
): TlsCheckOutcome {
  return {
    status: SslMonitorStatus.MONITORING_ERROR,
    errorCode: code,
    errorMessage: message,
    durationMs: Math.max(0, Math.round(performance.now() - started)),
    resolvedAddresses: addresses,
    certificate: null,
    tlsVersion: null,
    cipherName: null,
    hostnameVerified: false,
    chainValid: false,
    trustError: null,
    chain: [],
  };
}

@Injectable()
export class TlsCertificateChecker {
  private readonly defaultTimeoutMs: number;
  private readonly roots = trustedRootFingerprints();

  constructor(config: ConfigService) {
    this.defaultTimeoutMs = config.get<number>('SSL_MONITOR_TIMEOUT_MS') ?? 10_000;
  }

  async check(
    hostname: string,
    port = 443,
    overrides: TlsCheckOverrides = {},
  ): Promise<TlsCheckOutcome> {
    const started = performance.now();
    const timeoutMs = overrides.timeoutMs ?? this.defaultTimeoutMs;
    const serverName = overrides.servername ?? hostname;

    let addresses: string[] = [];
    if (overrides.addressOverride) {
      addresses = [overrides.addressOverride];
    } else {
      try {
        const records = await dns.lookup(hostname, { all: true, verbatim: true });
        addresses = [...new Set(records.map((record) => record.address))];
      } catch {
        return failure('DNS_FAILURE', 'DNS resolution failed for this hostname', started);
      }
      if (addresses.length === 0) {
        return failure('DNS_FAILURE', 'DNS resolution returned no addresses', started);
      }
    }

    let socket: tls.TLSSocket | null = null;
    let lastFailure: CheckFailure | null = null;
    for (const address of addresses) {
      const elapsed = performance.now() - started;
      const remaining = Math.max(1_000, timeoutMs - elapsed);
      try {
        socket = await this.connect(address, port, serverName, remaining);
        break;
      } catch (error) {
        lastFailure =
          error instanceof CheckFailure
            ? error
            : new CheckFailure('NETWORK_ERROR', 'The TLS connection failed');
        // A refused or timed-out address may be an unreachable address family;
        // try the next resolved address before giving up.
      }
    }
    if (!socket) {
      return failure(
        lastFailure?.code ?? 'NETWORK_ERROR',
        lastFailure?.message ?? 'The TLS connection failed',
        started,
        addresses,
      );
    }

    try {
      const peer = socket.getPeerCertificate(true);
      if (!peer || !peer.raw) {
        return failure('TLS_HANDSHAKE_FAILED', 'The server did not present a certificate', started, addresses);
      }

      const leaf = new X509Certificate(peer.raw);
      const validFrom = new Date(leaf.validFrom);
      const validTo = new Date(leaf.validTo);
      const subjectObject = nameRecord(leaf.subject);
      const issuerObject = nameRecord(leaf.issuer);
      const hostnameError = tls.checkServerIdentity(serverName, peer);
      const hostnameVerified = hostnameError === undefined;

      const rawAuthError = socket.authorizationError as unknown;
      const authCode =
        rawAuthError && typeof rawAuthError === 'object'
          ? (rawAuthError as NodeJS.ErrnoException).code
          : undefined;
      const trustErrorMessage =
        rawAuthError == null
          ? null
          : typeof rawAuthError === 'string'
            ? rawAuthError
            : ((rawAuthError as Error).message ?? String(rawAuthError));

      // `authorized` is false for any verification failure. A hostname
      // mismatch is the one case where the chain itself is still trusted.
      let chainValid = socket.authorized;
      if (!chainValid && authCode === 'ERR_TLS_CERT_ALTNAME_INVALID') {
        chainValid = true;
      }

      const chain = this.buildChain(peer);
      const certificate: CheckedCertificate = {
        subject: formatName(subjectObject),
        issuer: formatName(issuerObject),
        commonName:
          textValue(subjectObject?.CN) ??
          textValue(subjectObject?.commonName) ??
          textValue(subjectObject?.OU),
        sans: parseSans(leaf.subjectAltName),
        serialNumber: leaf.serialNumber ?? null,
        fingerprintSha256: leaf.fingerprint256 ?? null,
        signatureAlgorithm: signatureAlgorithmOf(leaf.raw),
        publicKeyAlgorithm: keyAlgorithm(leaf.publicKey.asymmetricKeyType),
        publicKeyBits: keyBits(
          leaf.publicKey.asymmetricKeyType,
          leaf.publicKey.asymmetricKeyDetails as Record<string, unknown> | undefined,
        ),
        validFrom,
        validTo,
        remainingDays: remainingDays(validTo),
      };

      const status = evaluateCertificateStatus({
        validTo,
        hostnameVerified,
        chainValid,
        warningThresholdDays: overrides.warningThresholdDays ?? [30, 14, 7, 1],
      });

      return {
        status,
        errorCode: null,
        errorMessage: null,
        durationMs: Math.max(0, Math.round(performance.now() - started)),
        resolvedAddresses: addresses,
        certificate,
        tlsVersion: socket.getProtocol() ?? null,
        cipherName: socket.getCipher()?.name ?? null,
        hostnameVerified,
        chainValid,
        trustError: chainValid ? null : trustErrorMessage,
        chain,
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : 'The TLS check failed';
      return failure('TLS_HANDSHAKE_FAILED', message, started, addresses);
    } finally {
      socket.end();
      socket.destroy();
    }
  }

  private connect(
    address: string,
    port: number,
    serverName: string,
    timeoutMs: number,
  ): Promise<tls.TLSSocket> {
    return new Promise((resolve, reject) => {
      let settled = false;
      const socket = tls.connect({
        host: address,
        port,
        servername: serverName,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      });
      const finish = (error?: CheckFailure) => {
        if (settled) return;
        settled = true;
        if (error) {
          socket.destroy();
          reject(error);
        } else {
          resolve(socket);
        }
      };
      socket.once('secureConnect', () => finish());
      socket.once('timeout', () =>
        finish(new CheckFailure('TIMEOUT', 'The TLS connection timed out')),
      );
      socket.once('error', (error: NodeJS.ErrnoException) =>
        finish(mapNetworkError(error)),
      );
    });
  }

  private buildChain(peer: tls.PeerCertificate): CheckChainEntry[] {
    const chain: CheckChainEntry[] = [];
    const seen = new Set<string>();
    let current: tls.PeerCertificate | undefined = peer;
    while (current?.raw && chain.length < 12) {
      let certificate: X509Certificate;
      try {
        certificate = new X509Certificate(current.raw);
      } catch {
        break;
      }
      if (seen.has(certificate.fingerprint256)) break;
      seen.add(certificate.fingerprint256);
      const subjectName = nameRecord(certificate.subject);
      const issuerName = nameRecord(certificate.issuer);
      const subject = formatName(subjectName);
      const issuer = formatName(issuerName);
      chain.push({
        subject,
        issuer,
        commonName: textValue(subjectName?.CN),
        validFrom: certificate.validFrom || null,
        validTo: certificate.validTo || null,
        isCA: certificate.ca,
        selfSigned: subject !== null && subject === issuer,
        trustedRoot: this.roots.has(certificate.fingerprint256),
        fingerprintSha256: certificate.fingerprint256 ?? null,
      });
      const next: tls.PeerCertificate | undefined = (
        current as tls.PeerCertificate & {
          issuerCertificate?: tls.PeerCertificate;
        }
      ).issuerCertificate;
      if (!next || next === current) break;
      current = next;
    }
    return chain;
  }
}
