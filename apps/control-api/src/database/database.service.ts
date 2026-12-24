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
