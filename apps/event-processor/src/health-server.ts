import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { createHttpLogger } from '@shieldx/observability';
import type { Logger } from 'pino';
import { buildLiveness, buildReadiness, type ReadinessProbes } from './health';
import type { EventProcessorEnv } from '@shieldx/shared-types';

export interface HealthServerOptions {
  host: string;
  port: number;
  env: Pick<EventProcessorEnv, 'APP_ENV' | 'SERVICE_VERSION'>;
  logger: Logger;
  probes: ReadinessProbes;
  startedAt: number;
}

export function createHealthServer(options: HealthServerOptions): http.Server {
  const httpLogger = createHttpLogger(options.logger);

  return http.createServer((request: IncomingMessage, response: ServerResponse) => {
    httpLogger(request, response, () => {
      void handleRequest(request, response, options).catch((error: unknown) => {
        options.logger.error({ err: error }, 'Health request failed');
        if (!response.headersSent) {
          response.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
        }
        response.end(JSON.stringify({ status: 'down', error: 'internal_error' }));
      });
    });
  });
}

async function handleRequest(
  request: IncomingMessage,
  response: ServerResponse,
  options: HealthServerOptions,
): Promise<void> {
  const url = request.url ?? '/';
  const method = request.method ?? 'GET';

  if (method !== 'GET') {
    sendJson(response, 405, { status: 'down', error: 'method_not_allowed' });
    return;
  }

  if (url === '/health/live' || url === '/health' || url === '/healthz') {
    sendJson(response, 200, buildLiveness(options.env, options.startedAt));
    return;
  }

  if (url === '/health/ready' || url === '/readyz') {
    const result = await buildReadiness(options.env, options.probes, options.startedAt);
    sendJson(response, result.status === 'down' ? 503 : 200, result);
    return;
  }

  sendJson(response, 404, { status: 'down', error: 'not_found' });
}

function sendJson(response: ServerResponse, statusCode: number, body: unknown): void {
  response.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  response.end(JSON.stringify(body));
}
