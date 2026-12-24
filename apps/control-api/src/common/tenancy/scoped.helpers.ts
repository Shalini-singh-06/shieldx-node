import { Prisma, type DatabaseTransaction } from '@shieldx/database';
import { z } from 'zod';
import { errors } from '../errors/app-exception';

export const uuidSchema = z.string().uuid('Expected a UUID');

export const listQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).default(0),
  search: z.string().trim().max(200).optional(),
});

export type ListQuery = z.infer<typeof listQuerySchema>;

export function dateRangeShape() {
  return {
    from: z.coerce.date().optional(),
    to: z.coerce.date().optional(),
  };
}

export function page<T>(items: T[], total: number, query: { limit: number; offset: number }) {
  return { total, limit: query.limit, offset: query.offset, items };
}

export function assertValidId(id: string, message = 'Resource not found'): void {
  if (!z.string().uuid().safeParse(id).success) {
    throw errors.notFound(message);
  }
}

export interface AuditEntry {
  organizationId: string;
  actorId: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  metadata?: Prisma.InputJsonValue;
}

/**
 * Writes a privileged-change audit row inside the same transaction as the
 * change it describes, so a failed write cannot leave a phantom audit entry.
 */
export async function audit(
  tx: DatabaseTransaction,
  entry: AuditEntry,
): Promise<void> {
  await tx.auditLog.create({
    data: {
      organizationId: entry.organizationId,
      actorId: entry.actorId,
      action: entry.action,
      resourceType: entry.resourceType,
      resourceId: entry.resourceId ?? null,
      metadata: entry.metadata ?? {},
    },
  });
}

/**
 * Guards a tenant-scoped lookup and narrows its type. Use as a statement:
 *   const record = await ...;
 *   present(record, 'Record not found');
 */
export function present<T>(
  value: T | null | undefined,
  message?: string,
): asserts value is T {
  if (value === null || value === undefined) {
    throw errors.notFound(message);
  }
}

/** Value-returning variant for concise `return presentValue(...)` lookups. */
export function presentValue<T>(value: T | null | undefined, message?: string): T {
  present(value, message);
  return value;
}

/**
 * Resolves the id of a seeded system role so runtime membership rows can carry
 * a relational role reference alongside the legacy role enum.
 */
export async function systemRoleId(
  tx: DatabaseTransaction,
  key: string,
): Promise<string | null> {
  const role = await tx.role.findFirst({
    where: { organizationId: null, key, isSystem: true },
    select: { id: true },
  });
  return role?.id ?? null;
}
