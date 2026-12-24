import { ConfigService } from '@nestjs/config';
import { createLogger } from '@shieldx/observability';
import type { Logger } from 'pino';

export const APP_LOGGER = Symbol('APP_LOGGER');

export const loggerProvider = {
  provide: APP_LOGGER,
  inject: [ConfigService],
  useFactory: (config: ConfigService): Logger =>
    createLogger({
      service: 'control-api',
      environment: config.get<string>('APP_ENV') ?? 'development',
      version: config.get<string>('SERVICE_VERSION') ?? '0.1.0',
      level: config.get<string>('LOG_LEVEL') ?? 'info',
    }),
};
