import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { AppException, errors } from '../common/errors/app-exception';
import {
  aiAnalysisResultSchema,
  type AiAnalysisResult,
} from './dto/ai.dto';

export interface AiServiceEvent {
  id: string;
  occurredAt: string;
  category: string;
  action: string;
  severity: string;
  method: string;
  path: string;
  statusCode: number | null;
  ruleId: string;
  sourceIp: string;
  country: string;
  userAgent: string;
  requestId: string;
  gatewayId: string;
  simulated: boolean;
  metadata: Record<string, unknown>;
}

export interface AiServiceIncident {
  id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  detectedAt: string | null;
  websiteId: string | null;
  websiteDomain: string | null;
  correlationKey: string | null;
}

export type AiAnalysisRequest =
  | { endpoint: 'incident'; body: { incident: AiServiceIncident; events: AiServiceEvent[] } }
  | { endpoint: 'classify'; body: { events: AiServiceEvent[]; incident?: AiServiceIncident } }
  | { endpoint: 'correlate'; body: { events: AiServiceEvent[]; incident?: AiServiceIncident } }
  | { endpoint: 'timeline'; body: { events: AiServiceEvent[]; incident?: AiServiceIncident } }
  | {
      endpoint: 'report/daily';
      body: {
        rangeStart: string;
        rangeEnd: string;
        events: AiServiceEvent[];
        incidents: AiServiceIncident[];
      };
    }
  | {
      endpoint: 'query';
      body: {
        question: string;
        events: AiServiceEvent[];
        incidents: AiServiceIncident[];
      };
    };

/**
 * Thin, bounded HTTP client for the internal AI service.
 *
 * The client never forwards cookies or user credentials: only the internal
 * token and a tenant header. A non-2xx response is surfaced as a controlled
 * 502 so provider internals cannot leak to a dashboard user.
 */
@Injectable()
export class AiClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number;
  private readonly enabled: boolean;

  constructor(config: ConfigService) {
    this.baseUrl = (config.get<string>('AI_SERVICE_URL') ?? 'http://localhost:9001').replace(
      /\/$/,
      '',
    );
    this.token = config.get<string>('AI_SERVICE_TOKEN') ?? '';
    this.timeoutMs = config.get<number>('AI_SERVICE_TIMEOUT_MS') ?? 15_000;
    this.enabled = config.get<boolean>('AI_ANALYSIS_ENABLED') ?? true;
  }

  get isEnabled(): boolean {
    return this.enabled;
  }

  async analyze(tenantId: string, request: AiAnalysisRequest): Promise<AiAnalysisResult> {
    if (!this.enabled) {
      throw new AppException(
        'AI_SERVICE_UNAVAILABLE',
        'AI analysis is disabled by configuration',
        503,
      );
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}/v1/analyze/${request.endpoint}`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-tenant-id': tenantId,
          ...(this.token ? { 'x-internal-token': this.token } : {}),
        },
        body: JSON.stringify(request.body),
        signal: controller.signal,
      });
    } catch (error) {
      const timedOut = error instanceof Error && error.name === 'AbortError';
      throw new AppException(
        'AI_SERVICE_UNAVAILABLE',
        timedOut
          ? 'The AI service did not respond in time'
          : 'The AI service is unreachable',
        502,
      );
    } finally {
      clearTimeout(timer);
    }

    if (!response.ok) {
      let reason = '';
      try {
        const payload = (await response.json()) as { details?: { reason?: string } };
        reason = payload.details?.reason ?? '';
      } catch {
        reason = '';
      }
      throw new AppException(
        'AI_SERVICE_UNAVAILABLE',
        'The AI service could not produce a valid analysis',
        502,
        reason ? { reason } : undefined,
      );
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      throw new AppException(
        'AI_SERVICE_UNAVAILABLE',
        'The AI service returned an unreadable response',
        502,
      );
    }

    const parsed = aiAnalysisResultSchema.safeParse(payload);
    if (!parsed.success) {
      throw new AppException(
        'AI_SERVICE_UNAVAILABLE',
        'The AI service returned output that failed schema validation',
        502,
      );
    }
    return parsed.data;
  }

  async usage(tenantId: string): Promise<{
    tenantId: string;
    analyses: number;
    inputTokens: number;
    outputTokens: number;
    totalTokens: number;
    costUsd: number;
    byKind: Record<string, number>;
    provider: string;
    simulated: boolean;
    notice: string;
  }> {
    if (!this.enabled) {
      return {
        tenantId,
        analyses: 0,
        inputTokens: 0,
        outputTokens: 0,
        totalTokens: 0,
        costUsd: 0,
        byKind: {},
        provider: 'local',
        simulated: true,
        notice: 'AI analysis is disabled by configuration.',
      };
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await fetch(`${this.baseUrl}/v1/usage`, {
        headers: {
          'x-tenant-id': tenantId,
          ...(this.token ? { 'x-internal-token': this.token } : {}),
        },
        signal: controller.signal,
      });
      if (!response.ok) {
        throw errors.notFound('AI usage is unavailable');
      }
      return (await response.json()) as Awaited<ReturnType<AiClient['usage']>>;
    } catch (error) {
      if (error instanceof AppException) {
        throw error;
      }
      throw new AppException(
        'AI_SERVICE_UNAVAILABLE',
        'The AI service usage endpoint is unreachable',
        502,
      );
    } finally {
      clearTimeout(timer);
    }
  }
}
