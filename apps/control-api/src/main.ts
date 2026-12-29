import './telemetry';
import 'reflect-metadata';
import { ConfigService } from '@nestjs/config';
import { NestFactory } from '@nestjs/core';
import { createHttpLogger } from '@shieldx/observability';
import type { Logger } from 'pino';
import { AppModule } from './app.module';
import { configureApplication } from './app.setup';
import { DatabaseService } from './database/database.service';
import { APP_LOGGER } from './logging/logger.provider';
import { PinoLoggerService } from './logging/pino-logger.service';

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create(AppModule, { bufferLogs: true, logger: false });
  const config = app.get(ConfigService);
  const logger = app.get<Logger>(APP_LOGGER);

  app.useLogger(new PinoLoggerService(logger));
  app.use(createHttpLogger(logger));
  configureApplication(app, config);
  app.enableShutdownHooks();

  const database = app.get(DatabaseService);
  const rls = await database.verifyRowLevelSecurity();
  if (!rls.compliant) {
    const message = `Tenant isolation is degraded: ${rls.reason}`;
    if ((config.get<string>('APP_ENV') ?? 'development') === 'production') {
      throw new Error(`${message}. Connect as the non-superuser application role.`);
    }
    logger.warn({ databaseRole: rls.role }, message);
  } else {
    logger.info({ databaseRole: rls.role }, 'Row-level security role verified');
  }

  const host = config.get<string>('CONTROL_API_HOST') ?? '0.0.0.0';
  const port = config.get<number>('CONTROL_API_PORT') ?? 3000;

  await app.listen(port, host);
  logger.info({ host, port }, 'Control API listening');
}

bootstrap().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'Unknown startup failure';
  process.stderr.write(
    `${JSON.stringify({ level: 'fatal', service: 'control-api', message })}\n`,
  );
  process.exitCode = 1;
});
