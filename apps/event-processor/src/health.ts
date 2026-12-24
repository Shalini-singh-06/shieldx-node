import {
  buildHealthResponse,
  type ComponentHealth,
  type EventProcessorEnv,
  type HealthResponse,
} from '@shieldx/shared-types';

export interface ReadinessProbes {
  database: () => Promise<ComponentHealth>;
  redis: () => Promise<ComponentHealth>;
  eventBus?: () => Promise<ComponentHealth>;
  clickhouse?: () => Promise<ComponentHealth>;
}

export async function buildReadiness(
  env: Pick<EventProcessorEnv, 'APP_ENV' | 'SERVICE_VERSION'>,
  probes: ReadinessProbes,
  startedAt: number,
): Promise<HealthResponse> {
  const [database, redis, eventBus, clickhouse] = await Promise.all([
    probes.database(),
    probes.redis(),
    probes.eventBus?.(),
    probes.clickhouse?.(),
  ]);

  const checks: Record<string, ComponentHealth> = { database, redis };
  if (eventBus) {
    checks.eventBus = eventBus;
  }
  if (clickhouse) {
    checks.clickhouse = clickhouse;
  }

  return buildHealthResponse({
    service: 'event-processor',
    version: env.SERVICE_VERSION,
    environment: env.APP_ENV,
    startedAt,
    checks,
  });
}

export function buildLiveness(
  env: Pick<EventProcessorEnv, 'APP_ENV' | 'SERVICE_VERSION'>,
  startedAt: number,
): HealthResponse {
  return buildHealthResponse({
    service: 'event-processor',
    version: env.SERVICE_VERSION,
    environment: env.APP_ENV,
    startedAt,
    checks: {},
  });
}
