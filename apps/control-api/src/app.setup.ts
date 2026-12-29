import type { INestApplication } from '@nestjs/common';
import { RequestMethod, VersioningType } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import type { ConfigService } from '@nestjs/config';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import cookieParser from 'cookie-parser';
import type { NextFunction, Request, Response } from 'express';
import helmet from 'helmet';
import { AllExceptionsFilter } from './common/errors/all-exceptions.filter';

/**
 * Shared HTTP hardening used by both the runtime bootstrap and integration
 * tests so tests exercise the same middleware and route prefix as production.
 */
export function configureApplication(app: INestApplication, config: ConfigService): void {
  app.setGlobalPrefix('api', {
    exclude: [
      { path: 'health', method: RequestMethod.GET },
      { path: 'health/live', method: RequestMethod.GET },
      { path: 'health/ready', method: RequestMethod.GET },
    ],
  });
  app.enableVersioning({
    type: VersioningType.HEADER,
    header: 'X-API-Version',
    defaultVersion: '1',
  });
  // Header-based versioning is explicit, but unversioned clients (including
  // the dashboard's older calls) fall back to the current stable version.
  app.use((request: Request, _response: Response, next: NextFunction) => {
    if (!request.headers['x-api-version']) {
      request.headers['x-api-version'] = '1';
    }
    next();
  });
  app.use(cookieParser());
  app.use(helmet());
  // Gateway batches can be larger than the 100kb Express default while still
  // being bounded by EVENT_INGEST_MAX_BATCH at the collector.
  (app as NestExpressApplication).useBodyParser('json', { limit: '2mb' });
  app.enableCors({
    origin: config.get<string[]>('CORS_ORIGINS') ?? [],
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
      'content-type',
      'authorization',
      'x-request-id',
      'x-csrf-token',
      'x-api-version',
    ],
    exposedHeaders: [
      'x-request-id',
      'x-export-row-count',
      'x-export-total',
      'x-export-truncated',
      'x-export-max-rows',
    ],
  });

  const express = app.getHttpAdapter().getInstance() as {
    set: (key: string, value: unknown) => void;
  };
  express.set('trust proxy', config.get<string>('TRUST_PROXY'));

  // Phase 15 S-02: documentation is opt-in. It is never mounted by default so
  // a production deployment cannot leak the full API surface by accident.
  if (config.get<boolean>('ENABLE_API_DOCS') === true) {
    const swaggerConfig = new DocumentBuilder()
      .setTitle('ShieldX Control API')
      .setDescription(
        'Tenant-isolated control plane for the ShieldX website and API security platform. ' +
          'Every organization-scoped route requires an authenticated session, an active ' +
          'membership in the organization and the listed permission.',
      )
      .setVersion('4.0.0')
      .addCookieAuth(
        config.get<string>('AUTH_SESSION_COOKIE_NAME') ?? 'shieldx_session',
        { type: 'apiKey', in: 'cookie' },
        'session',
      )
      .addApiKey(
        { type: 'apiKey', in: 'header', name: 'x-csrf-token' },
        'csrf',
      )
      .addApiKey(
        { type: 'apiKey', in: 'header', name: 'X-API-Version' },
        'version',
      )
      .build();
    const document = SwaggerModule.createDocument(app, swaggerConfig);
    SwaggerModule.setup('docs', app, document, { useGlobalPrefix: true });
  }

  app.useGlobalFilters(new AllExceptionsFilter());
}
