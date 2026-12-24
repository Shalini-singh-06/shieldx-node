import type { CanActivate, ExecutionContext } from '@nestjs/common';
import { Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { REQUIRED_PERMISSION_KEY } from '../common/decorators/auth.decorators';
import { errors } from '../common/errors/app-exception';
import type { RequestWithAuth } from '../common/http/request.types';
import { hasPermission, type Permission } from './permissions';

@Injectable()
export class PermissionsGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const permission = this.reflector.getAllAndOverride<Permission | undefined>(
      REQUIRED_PERMISSION_KEY,
      [context.getHandler(), context.getClass()],
    );
    if (!permission) {
      return true;
    }
    const request = context.switchToHttp().getRequest<RequestWithAuth>();
    const access = request.organizationAccess;
    if (!access) {
      throw errors.forbidden();
    }
    if (!hasPermission(access.role, permission)) {
      throw errors.forbidden();
    }
    return true;
  }
}
