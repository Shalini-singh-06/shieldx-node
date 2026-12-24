import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  buildHealthResponse,
  type ComponentHealth,
  type HealthResponse,
} from '@shieldx/shared-types';

export interface HealthProbe {
  check(): Promise<ComponentHealth>;
}

export const DATABASE_PROBE = Symbol('DATABASE_PROBE');
export const REDIS_PROBE = Symbol('REDIS_PROBE');

const SERVICE_NAME = 'control-api';

@Injectable()
export class HealthService {
  private readonly startedAt = Date.now();

  constructor(
    @Inject(DATABASE_PROBE) private readonly database: HealthProbe,
    @Inject(REDIS_PROBE) private readonly cache: HealthProbe,
    private readonly config: ConfigService,
  ) {}

  liveness(): HealthResponse {
    return this.build({});
  }

  async readiness(): Promise<HealthResponse> {
    const [database, redis] = await Promise.all([this.database.check(), this.cache.check()]);
    return this.build({ database, redis });
  }

  private build(checks: Record<string, ComponentHealth>): HealthResponse {
    return buildHealthResponse({
      service: SERVICE_NAME,
      version: this.config.get<string>('SERVICE_VERSION') ?? '0.1.0',
      environment: this.config.get<string>('APP_ENV') ?? 'development',
      startedAt: this.startedAt,
      checks,
    });
  }
}