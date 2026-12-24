import { Controller, Get, Header, Res } from '@nestjs/common';
import type { HealthResponse } from '@shieldx/shared-types';
import type { Response } from 'express';
import { Public } from '../common/decorators/auth.decorators';
import { HealthService } from './health.service';

@Controller('health')
@Public()
export class HealthController {
  constructor(private readonly health: HealthService) {}

  @Get()
  @Header('Cache-Control', 'no-store')
  async aggregate(@Res({ passthrough: true }) response: Response): Promise<HealthResponse> {
    return this.respondWithReadiness(response);
  }

  @Get('live')
  @Header('Cache-Control', 'no-store')
  liveness(): HealthResponse {
    return this.health.liveness();
  }

  @Get('ready')
  @Header('Cache-Control', 'no-store')
  async readiness(@Res({ passthrough: true }) response: Response): Promise<HealthResponse> {
    return this.respondWithReadiness(response);
  }

  private async respondWithReadiness(response: Response): Promise<HealthResponse> {
    const result = await this.health.readiness();
    if (result.status === 'down') {
      response.status(503);
    }
    return result;
  }
}