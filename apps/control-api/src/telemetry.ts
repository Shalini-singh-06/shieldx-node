import { startTelemetry } from '@shieldx/observability';

// Loaded before Nest so HTTP, PostgreSQL and Redis instrumentations patch the
// libraries before any module imports them.
startTelemetry({
  serviceName: process.env.OTEL_SERVICE_NAME ?? 'shieldx-control-api',
  serviceVersion: process.env.SERVICE_VERSION ?? '0.1.0',
  environment: process.env.APP_ENV ?? 'development',
});
