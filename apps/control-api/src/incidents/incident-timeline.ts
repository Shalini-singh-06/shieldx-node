import { createHash } from 'node:crypto';
import { Prisma, type DatabaseTransaction } from '@shieldx/database';

/** Canonical JSON so JSONB key reordering cannot invalidate the chain. */
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, item]) => item !== undefined)
    .sort(([left], [right]) => left.localeCompare(right));
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${stableStringify(item)}`).join(',')}}`;
}

export interface TimelineInput {
  organizationId: string;
  incidentId: string;
  type: string;
  message: string;
  actorId: string | null;
  metadata?: Prisma.InputJsonValue;
}

/**
 * Appends a hash-chained timeline entry.
 *
 * The database rejects UPDATE and DELETE on `incident_timeline`, so this is the
 * only way history can change. A per-incident advisory lock serialises writers
 * so two concurrent requests cannot build a fork in the hash chain.
 */
export async function appendTimeline(
  tx: DatabaseTransaction,
  input: TimelineInput,
) {
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${input.incidentId}))`;
  const previous = await tx.incidentTimelineEntry.findFirst({
    where: { incidentId: input.incidentId },
    orderBy: [{ occurredAt: 'desc' }, { id: 'desc' }],
    select: { hash: true },
  });
  const previousHash = previous?.hash ?? '';
  const occurredAt = new Date();
  const metadata = input.metadata ?? {};
  const hash = createHash('sha256')
    .update(
      stableStringify({
        previousHash,
        organizationId: input.organizationId,
        incidentId: input.incidentId,
        type: input.type,
        message: input.message,
        actorId: input.actorId,
        metadata,
        occurredAt: occurredAt.toISOString(),
      }),
    )
    .digest('hex');

  return tx.incidentTimelineEntry.create({
    data: {
      organizationId: input.organizationId,
      incidentId: input.incidentId,
      type: input.type,
      message: input.message,
      actorId: input.actorId,
      metadata,
      previousHash,
      hash,
      occurredAt,
    },
  });
}
