import { Controller, Get, UseGuards } from '@nestjs/common';
import { PlatformAdminGuard } from '../rbac/platform-admin.guard';
import { PlatformService } from './platform.service';

@Controller('platform')
@UseGuards(PlatformAdminGuard)
export class PlatformController {
  constructor(private readonly platform: PlatformService) {}

  @Get('organizations')
  async organizations() {
    return { organizations: await this.platform.listOrganizations() };
  }

  @Get('users')
  async users() {
    return { users: await this.platform.listUsers() };
  }

  @Get('analytics')
  async analytics() {
    return this.platform.analytics();
  }
}
