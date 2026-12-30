import { Module } from '@nestjs/common';
import { SecurityPerformanceController } from './security-performance.controller';
import { SecurityPerformanceService } from './security-performance.service';

@Module({
  controllers: [SecurityPerformanceController],
  providers: [SecurityPerformanceService],
  exports: [SecurityPerformanceService],
})
export class SecurityPerformanceModule {}
