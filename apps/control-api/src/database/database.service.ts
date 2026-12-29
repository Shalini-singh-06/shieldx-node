import { Injectable, type OnModuleDestroy } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  checkDatabase,
  createPrismaClient,
  withDatabaseContext,
  type DatabaseTransaction,
  type PrismaClient,
  type TenantDatabaseContext,
} from '@shieldx/database';
import type { ComponentHealth } from '@shieldx/shared-types';

@Injectable()
export class DatabaseService implements OnModuleDestroy {
  private readonly prisma: PrismaClient;

  constructor(config: ConfigService) {
    this.prisma = createPrismaClient({
      databaseUrl: config.getOrThrow<string>('DATABASE_URL'),
    });
  }

  get client(): PrismaClient {
    return this.prisma;
  }

  async check(): Promise<ComponentHealth> {
    return checkDatabase(this.prisma);
  }

  /**
   * PostgreSQL only enforces row-level security for roles that are neither
   * SUPERUSER nor BYPASSRLS; FORCE ROW LEVEL SECURITY does not constrain either
   * attribute. The default docker-compose deployment used to connect as the
   * bootstrap superuser, which silently disabled every tenant isolation policy.
   * This check makes that misconfiguration loud (and fatal in production).
   */
  async verifyRowLevelSecurity(): Promise<{
    compliant: boolean;
    role: string;
    reason: string | null;
  }> {
    const rows = await this.prisma.$queryRaw<
      Array<{ rolname: string; rolsuper: boolean; rolbypassrls: boolean }>
    >`SELECT rolname, rolsuper, rolbypassrls
        FROM pg_roles
       WHERE rolname = current_user`;
    const role = rows[0];
    if (!role) {
      return { compliant: false, role: 'unknown', reason: 'current role not found' };
    }
    if (role.rolsuper || role.rolbypassrls) {
      const attributes = [
        role.rolsuper ? 'SUPERUSER' : null,
        role.rolbypassrls ? 'BYPASSRLS' : null,
      ]
        .filter(Boolean)
        .join(' + ');
      return {
        compliant: false,
        role: role.rolname,
        reason: `role is ${attributes}; row-level security is not enforced`,
      };
    }
    return { compliant: true, role: role.rolname, reason: null };
  }

  /**
   * Every organization-scoped query must run through this helper so the
   * transaction carries app.current_organization for PostgreSQL RLS.
   */
  withContext<T>(
    context: TenantDatabaseContext,
    work: (tx: DatabaseTransaction) => Promise<T>,
  ): Promise<T> {
    return withDatabaseContext(this.prisma, context, work);
  }

  withOrganization<T>(
    organizationId: string,
    userId: string | null,
    work: (tx: DatabaseTransaction) => Promise<T>,
  ): Promise<T> {
    return withDatabaseContext(this.prisma, { organizationId, userId }, work);
  }

  withUser<T>(userId: string, work: (tx: DatabaseTransaction) => Promise<T>): Promise<T> {
    return withDatabaseContext(this.prisma, { userId }, work);
  }

  async onModuleDestroy(): Promise<void> {
    await this.prisma.$disconnect();
  }
}
