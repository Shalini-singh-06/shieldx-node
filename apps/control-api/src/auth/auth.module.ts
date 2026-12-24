import { Global, Module } from '@nestjs/common';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { SessionService } from './session.service';
import { CsrfGuard } from './guards/csrf.guard';
import { MfaEnforcementGuard } from './guards/mfa-enforcement.guard';
import { OrganizationContextGuard } from './guards/organization-context.guard';
import { SessionAuthGuard } from './guards/session-auth.guard';
import { PlatformAdminGuard } from '../rbac/platform-admin.guard';
import { PermissionsGuard } from '../rbac/permissions.guard';

@Global()
@Module({
  controllers: [AuthController],
  providers: [
    AuthService,
    SessionService,
    SessionAuthGuard,
    CsrfGuard,
    MfaEnforcementGuard,
    OrganizationContextGuard,
    PermissionsGuard,
    PlatformAdminGuard,
  ],
  exports: [
    AuthService,
    SessionService,
    SessionAuthGuard,
    CsrfGuard,
    MfaEnforcementGuard,
    OrganizationContextGuard,
    PermissionsGuard,
    PlatformAdminGuard,
  ],
})
export class AuthModule {}
