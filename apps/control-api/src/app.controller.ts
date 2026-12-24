import { Controller, Get } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

@Controller()
export class AppController {
  constructor(private readonly config: ConfigService) {}

  @Get()
  serviceInfo() {
    return {
      name: 'shieldx-control-api',
      version: this.config.get<string>('SERVICE_VERSION') ?? '0.1.0',
      environment: this.config.get<string>('APP_ENV') ?? 'development',
      status: 'running',
      health: {
        liveness: '/health/live',
        readiness: '/health/ready',
      },
    };
  }
}
