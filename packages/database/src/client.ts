import { PrismaClient, type Prisma } from '@prisma/client';
import type { ComponentHealth } from '@shieldx/shared-types';

export interface CreatePrismaClientOptions {
  databaseUrl: string;
  logQueries?: boolean;
}

export function createPrismaClient(options: CreatePrismaClientOptions): PrismaClient {
  return new PrismaClient({
    datasources: {
      db: {
        url: options.databaseUrl,
      },
    },
    log: options.logQueries ? ['warn', 'error'] : ['error'],
  });
}

export async function checkDatabase(prisma: PrismaClient): Promise<ComponentHealth> {
  const startedAt = Date.now();
  try {
    await prisma.$queryRaw`SELECT 1`;
    return { status: 'ok', latencyMs: Date.now() - startedAt };
  } catch {
    return {
      status: 'down',
      latencyMs: Date.now() - startedAt,
      message: 'PostgreSQL readiness query failed',
    };
  }
}

export interface TenantDatabaseContext {
  organizationId?: string | null;
  userId?: string | null;
  /**
   * Capability context used only to look up the single invitation matching the
   * bearer token supplied by the invitee. The token hash is itself the secret.
   */
  invitationTokenHash?: string | null;
}

export type DatabaseTransaction = Prisma.TransactionClient;

/**
 * Run a unit of work inside a transaction that carries the validated tenant
 * context in transaction-local PostgreSQL settings. Row-Level Security policies
 * on organization-scoped tables read these values and reject any row that
 * belongs to another organization.
 *
 * The settings are local to the transaction, so pooled connections never leak
 * one request's tenant context into another request.
 */
export async function withDatabaseContext<T>(
  prisma: PrismaClient,
  context: TenantDatabaseContext,
  work: (tx: DatabaseTransaction) => Promise<T>,
): Promise<T> {
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT set_config('app.current_organization', ${context.organizationId ?? ''}, true)`;
    await tx.$executeRaw`SELECT set_config('app.current_user', ${context.userId ?? ''}, true)`;
    await tx.$executeRaw`SELECT set_config('app.current_invitation_token', ${context.invitationTokenHash ?? ''}, true)`;
    return work(tx);
  });
}

export function withOrganizationContext<T>(
  prisma: PrismaClient,
  organizationId: string,
  userId: string | null,
  work: (tx: DatabaseTransaction) => Promise<T>,
): Promise<T> {
  return withDatabaseContext(prisma, { organizationId, userId }, work);
}
