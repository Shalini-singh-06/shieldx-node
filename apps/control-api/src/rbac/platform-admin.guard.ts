import type { CanActivate, ExecutionContext } from '@nestjs/common';
import { Injectable } from '@nestjs/common';
import { PlatformRole } from '@shieldx/database';
import { errors } from '../common/errors/app-exception';
import type { RequestWithAuth } from '../common/http/request.types';

@Injectable()
export class PlatformAdminGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<RequestWithAuth>();
    if (request.auth?.user.platformRole !== PlatformRole.SUPER_ADMIN) {
      throw errors.forbidden('Platform super admin access is required');
    }
    return true;
  }
}
