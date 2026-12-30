import { Module } from '@nestjs/common';
import { ApiAttackSurfaceController } from './api-attack-surface.controller';
import { ApiAttackSurfaceService } from './api-attack-surface.service';
import { ApiSecurityController } from './api-security.controller';
import { ApiSecurityService } from './api-security.service';

@Module({
  controllers: [ApiSecurityController, ApiAttackSurfaceController],
  providers: [ApiSecurityService, ApiAttackSurfaceService],
  exports: [ApiSecurityService, ApiAttackSurfaceService],
})
export class ApiSecurityModule {}
