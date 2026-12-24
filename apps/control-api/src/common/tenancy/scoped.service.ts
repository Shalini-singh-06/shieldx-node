import { Prisma, type DatabaseTransaction } from '@shieldx/database';
import type { AuthContext } from '../../auth/auth.types';
import { DatabaseService } from '../../database/database.service';
import type { OrganizationAccess } from '../http/request.types';
import { audit } from './scoped.helpers';

/**
 * Base class for organization-scoped domain services. Every operation runs
 * inside a transaction carrying the validated tenant context so PostgreSQL RLS
 * applies, and privileged writes record an audit entry in the same transaction.
 */
export abstract class ScopedService {
  protected constructor(protected readonly database: DatabaseService) {}

  protected run<T>(
    access: OrganizationAccess,
    auth: AuthContext,
    work: (tx: DatabaseTransaction) => Promise<T>,
  ): Promise<T> {
    return this.database.withOrganization(access.organizationId, auth.user.id, work);
  }

  protected recordAudit(
    tx: DatabaseTransaction,
    access: OrganizationAccess,
    auth: AuthContext,
    action: string,
    resourceType: string,
    resourceId: string | null,
    metadata: Prisma.InputJsonValue = {},
  ): Promise<void> {
    return audit(tx, {
      organizationId: access.organizationId,
      actorId: auth.user.id,
      action,
      resourceType,
      resourceId,
      metadata,
    });
  }
}
