import { ATTR_SERVICE_NAME, ATTR_SERVICE_VERSION } from '@opentelemetry/semantic-conventions';
import { getNodeAutoInstrumentations } from '@opentelemetry/auto-instrumentations-node';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';
import { resourceFromAttributes } from '@opentelemetry/resources';
import { NodeSDK } from '@opentelemetry/sdk-node';
import {
  AlwaysOffSampler,
  AlwaysOnSampler,
  ParentBasedSampler,
  TraceIdRatioBasedSampler,
  type Sampler,
} from '@opentelemetry/sdk-trace';

/**
 * OpenTelemetry bootstrap shared by the Node services.
 *
 * Telemetry is opt-in: without OTEL_ENABLED=true the SDK is never started, so
 * local development and unit tests keep their current behaviour. Traces are
 * exported over OTLP/HTTP to the ADOT collector sidecar, which forwards them to
 * AWS X-Ray. No sampling decision or trace payload contains application data
 * beyond standard HTTP/DB span attributes.
 */
export interface TelemetryOptions {
  serviceName: string;
  serviceVersion: string;
  environment: string;
}

let sdk: NodeSDK | undefined;
let shuttingDown = false;

/**
 * Build the root sampler from the standard OTEL_TRACES_SAMPLER variables. The
 * Terraform module sets `parentbased_traceidratio` with a 0.1 argument in
 * production and `parentbased_always_on` in staging.
 */
function buildSampler(): Sampler {
  const name = (process.env.OTEL_TRACES_SAMPLER ?? 'parentbased_always_on').toLowerCase();
  const rawArg = Number(process.env.OTEL_TRACES_SAMPLER_ARG ?? '1');
  const ratio = Number.isFinite(rawArg) ? Math.min(Math.max(rawArg, 0), 1) : 1;

  const root = (): Sampler => {
    switch (name) {
      case 'always_off':
        return new AlwaysOffSampler();
      case 'traceidratio':
        return new TraceIdRatioBasedSampler(ratio);
      case 'parentbased_traceidratio':
        return new TraceIdRatioBasedSampler(ratio);
      case 'always_on':
        return new AlwaysOnSampler();
      default:
        return new AlwaysOnSampler();
    }
  };

  // The parentbased_* variants honour an upstream sampling decision and apply
  // the chosen root sampler only when there is no parent. Plain variants apply
  // the sampler to every span root or not.
  if (name.startsWith('parentbased_')) {
    return new ParentBasedSampler({ root: root() });
  }
  return root();
}

export function startTelemetry(options: TelemetryOptions): void {
  if (sdk || shuttingDown) return;
  if (process.env.OTEL_ENABLED !== 'true') return;

  const endpoint = process.env.OTEL_EXPORTER_OTLP_ENDPOINT ?? 'http://127.0.0.1:4318';

  const instance = new NodeSDK({
    resource: resourceFromAttributes({
      [ATTR_SERVICE_NAME]: options.serviceName,
      [ATTR_SERVICE_VERSION]: options.serviceVersion,
      'deployment.environment.name': options.environment,
    }),
    sampler: buildSampler(),
    traceExporter: new OTLPTraceExporter({ url: `${endpoint.replace(/\/$/, '')}/v1/traces` }),
    instrumentations: [
      getNodeAutoInstrumentations({
        '@opentelemetry/instrumentation-fs': { enabled: false },
      }),
    ],
  });

  instance.start();
  sdk = instance;

  const shutdown = (): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    void instance.shutdown().catch(() => undefined);
  };

  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}

export async function shutdownTelemetry(): Promise<void> {
  if (!sdk) return;
  const instance = sdk;
  sdk = undefined;
  shuttingDown = true;
  await instance.shutdown();
}
