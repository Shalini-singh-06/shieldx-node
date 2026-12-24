import type { LoggerService } from '@nestjs/common';
import type { Logger } from 'pino';

export class PinoLoggerService implements LoggerService {
  constructor(private readonly logger: Logger) {}

  log(message: unknown, ...optionalParams: unknown[]): void {
    this.write('info', message, optionalParams);
  }

  error(message: unknown, ...optionalParams: unknown[]): void {
    this.write('error', message, optionalParams);
  }

  warn(message: unknown, ...optionalParams: unknown[]): void {
    this.write('warn', message, optionalParams);
  }

  debug(message: unknown, ...optionalParams: unknown[]): void {
    this.write('debug', message, optionalParams);
  }

  verbose(message: unknown, ...optionalParams: unknown[]): void {
    this.write('trace', message, optionalParams);
  }

  fatal(message: unknown, ...optionalParams: unknown[]): void {
    this.write('fatal', message, optionalParams);
  }

  private write(
    level: 'info' | 'error' | 'warn' | 'debug' | 'trace' | 'fatal',
    message: unknown,
    optionalParams: unknown[],
  ): void {
    const context = optionalParams.length > 0 ? optionalParams[0] : undefined;

    if (message instanceof Error) {
      this.logger[level]({ err: message, context }, message.message);
      return;
    }

    if (typeof message === 'string') {
      this.logger[level]({ context }, message);
      return;
    }

    this.logger[level]({ context, details: message }, 'Nest application log');
  }
}
