import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { IncidentEvidenceStatus } from '@shieldx/database';

export const MAX_EVIDENCE_BYTES = 10 * 1024 * 1024;

const ALLOWED_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
  'text/plain',
  'text/csv',
  'text/x-log',
  'application/json',
  'application/pdf',
  'application/zip',
  'application/x-yaml',
  'text/yaml',
  'application/octet-stream',
]);

const ALLOWED_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.txt',
  '.log',
  '.csv',
  '.json',
  '.pdf',
  '.zip',
  '.yaml',
  '.yml',
]);

/** Active content is never accepted, even for an authorized analyst. */
const BLOCKED_EXTENSIONS = new Set([
  '.exe',
  '.dll',
  '.so',
  '.bat',
  '.cmd',
  '.com',
  '.msi',
  '.ps1',
  '.sh',
  '.js',
  '.mjs',
  '.html',
  '.htm',
  '.svg',
  '.php',
  '.jar',
  '.war',
]);

const SECRET_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  { name: 'private key', pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: 'AWS access key', pattern: /AKIA[0-9A-Z]{16}/ },
  { name: 'Generic bearer token', pattern: /Bearer\s+[A-Za-z0-9\-._~+/]{24,}=*/ },
  { name: 'Password assignment', pattern: /(?:password|passwd|pwd)\s*[:=]\s*["']?[^\s"']{8,}/i },
];

export interface StoredEvidence {
  storageKey: string;
  checksum: string;
  status: IncidentEvidenceStatus;
  scanResult: string;
  sizeBytes: number;
}

export interface EvidenceValidationError {
  message: string;
}

export function evidenceRoot(): string {
  return path.resolve(
    process.env.INCIDENT_EVIDENCE_DIR ?? path.join(process.cwd(), '.incident-evidence'),
  );
}

export function validateEvidenceInput(fileName: string, contentType: string, sizeBytes: number): void {
  const ext = path.extname(fileName).toLowerCase();
  if (BLOCKED_EXTENSIONS.has(ext)) {
    throw new Error(`File type ${ext || '(none)'} is not allowed for security evidence`);
  }
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new Error(`Unsupported evidence extension ${ext || '(none)'}`);
  }
  if (!ALLOWED_TYPES.has(contentType.toLowerCase())) {
    throw new Error(`Unsupported evidence content type ${contentType}`);
  }
  if (sizeBytes > MAX_EVIDENCE_BYTES) {
    throw new Error('Evidence exceeds the 10 MiB size limit');
  }
}

/**
 * Local private object store used because no S3-compatible provider is
 * configured in this environment. Files are written with owner-only
 * permissions outside the web root and are only reachable through the API.
 *
 * Scanning is deterministic local inspection, not an antivirus engine:
 * executable magic bytes, EICAR test strings and obvious credential patterns
 * are rejected. This is documented as simulated scanning.
 */
export async function storeEvidence(params: {
  organizationId: string;
  incidentId: string;
  fileName: string;
  contentType: string;
  contentBase64: string;
}): Promise<StoredEvidence> {
  const buffer = Buffer.from(params.contentBase64, 'base64');
  if (buffer.length === 0) {
    throw new Error('Evidence content is empty');
  }
  if (buffer.length > MAX_EVIDENCE_BYTES) {
    throw new Error('Evidence exceeds the 10 MiB size limit');
  }
  validateEvidenceInput(params.fileName, params.contentType, buffer.length);

  const scan = scanBuffer(buffer, params.fileName);
  const checksum = createHash('sha256').update(buffer).digest('hex');
  const storageKey = path.posix.join(
    params.organizationId,
    params.incidentId,
    `${randomUUID()}${path.extname(params.fileName).toLowerCase()}`,
  );

  if (scan.status === IncidentEvidenceStatus.REJECTED) {
    return {
      storageKey,
      checksum,
      status: scan.status,
      scanResult: scan.result,
      sizeBytes: buffer.length,
    };
  }

  const target = path.join(evidenceRoot(), storageKey);
  await mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
  await writeFile(target, buffer, { mode: 0o600 });
  return {
    storageKey,
    checksum,
    status: scan.status,
    scanResult: scan.result,
    sizeBytes: buffer.length,
  };
}

export function scanBuffer(
  buffer: Buffer,
  fileName: string,
): { status: IncidentEvidenceStatus; result: string } {
  const head = buffer.subarray(0, 4);
  if (head[0] === 0x4d && head[1] === 0x5a) {
    return { status: IncidentEvidenceStatus.REJECTED, result: 'Executable (MZ) content rejected' };
  }
  if (head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) {
    return { status: IncidentEvidenceStatus.REJECTED, result: 'Executable (ELF) content rejected' };
  }
  if (buffer.length > 2 && buffer[0] === 0x23 && buffer[1] === 0x21) {
    return { status: IncidentEvidenceStatus.REJECTED, result: 'Script content rejected' };
  }
  const text = buffer.subarray(0, 512 * 1024).toString('utf8');
  if (text.includes('EICAR-STANDARD-ANTIVIRUS-TEST-FILE')) {
    return { status: IncidentEvidenceStatus.QUARANTINED, result: 'EICAR test signature detected' };
  }
  for (const { name, pattern } of SECRET_PATTERNS) {
    if (pattern.test(text)) {
      return {
        status: IncidentEvidenceStatus.QUARANTINED,
        result: `Potential secret detected (${name}); content quarantined`,
      };
    }
  }
  if (path.extname(fileName).toLowerCase() === '.zip') {
    return {
      status: IncidentEvidenceStatus.AVAILABLE,
      result: 'Archive accepted without recursive content inspection (local simulated scan)',
    };
  }
  return { status: IncidentEvidenceStatus.AVAILABLE, result: 'Local simulated scan passed' };
}

export async function readEvidence(storageKey: string): Promise<Buffer> {
  const root = evidenceRoot();
  const target = path.resolve(root, storageKey);
  if (!target.startsWith(root + path.sep)) {
    throw new Error('Invalid evidence storage key');
  }
  return readFile(target);
}

export async function removeEvidence(storageKey: string): Promise<void> {
  const root = evidenceRoot();
  const target = path.resolve(root, storageKey);
  if (!target.startsWith(root + path.sep)) return;
  await rm(target, { force: true });
}

function signingSecret(): string {
  const dedicated =
    process.env.INCIDENT_EVIDENCE_SIGNING_SECRET?.trim() ||
    process.env.AUTH_MFA_ENCRYPTION_KEY?.trim();
  if (dedicated) return dedicated;
  if (process.env.NODE_ENV === 'production') {
    // Never fall back to a predictable or unrelated secret in production.
    throw new Error(
      'INCIDENT_EVIDENCE_SIGNING_SECRET (or AUTH_MFA_ENCRYPTION_KEY) must be configured',
    );
  }
  // Local/test fallback only.
  return process.env.DATABASE_URL ?? 'shieldx-local-evidence';
}

export interface EvidenceToken {
  token: string;
  expiresAt: string;
}

export function signEvidenceLink(
  evidenceId: string,
  scope: string,
  ttlSeconds = 300,
): EvidenceToken {
  const expires = Math.floor(Date.now() / 1000) + ttlSeconds;
  const token = createHmac('sha256', signingSecret())
    .update(`${evidenceId}.${scope}.${expires}`)
    .digest('hex');
  return { token, expiresAt: new Date(expires * 1000).toISOString() };
}

export function verifyEvidenceLink(
  evidenceId: string,
  scope: string,
  expires: number,
  token: string,
): boolean {
  if (!Number.isFinite(expires) || expires * 1000 < Date.now()) return false;
  const expected = createHmac('sha256', signingSecret())
    .update(`${evidenceId}.${scope}.${expires}`)
    .digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(token);
  return a.length === b.length && timingSafeEqual(a, b);
}
