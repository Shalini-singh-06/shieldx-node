import { z } from 'zod';

export const healthStatusSchema = z.enum(['ok', 'degraded', 'down']);
export type HealthStatus = z.infer<typeof healthStatusSchema>;

export interface ComponentHealth {
  status: HealthStatus;
  latencyMs?: number;
  message?: string;
}

export interface HealthResponse {
  status: HealthStatus;
  service: string;
  version: string;
  environment: string;
  timestamp: string;
  uptimeSeconds: number;
  checks?: Record<string, ComponentHealth>;
}

export interface HealthResponseInput {
  service: string;
  version: string;
  environment: string;
  startedAt: number;
  checks?: Record<string, ComponentHealth>;
  now?: number;
}

export function buildHealthResponse(input: HealthResponseInput): HealthResponse {
  const now = input.now ?? Date.now();
  const checks = input.checks ?? {};
  const statuses = Object.values(checks).map((check) => check.status);

  let status: HealthStatus = 'ok';
  if (statuses.some((value) => value === 'down')) {
    status = 'down';
  } else if (statuses.some((value) => value === 'degraded')) {
    status = 'degraded';
  }

  return {
    status,
    service: input.service,
    version: input.version,
    environment: input.environment,
    timestamp: new Date(now).toISOString(),
    uptimeSeconds: Math.max(0, Math.round((now - input.startedAt) / 1000)),
    checks,
  };
}

export function isHealthy(response: Pick<HealthResponse, 'status'>): boolean {
  return response.status === 'ok';
}
