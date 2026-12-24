import { startTelemetry } from '@shieldx/observability';

// Loaded before the processor modules so PostgreSQL and HTTP instrumentation
// is registered first.
startTelemetry({
  serviceName: process.env.OTEL_SERVICE_NAME ?? 'shieldx-event-processor',
  serviceVersion: process.env.SERVICE_VERSION ?? '0.1.0',
  environment: process.env.APP_ENV ?? 'development',
});
