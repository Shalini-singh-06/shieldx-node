import { Body, Controller, HttpCode, Post, Res } from '@nestjs/common';
import type { Response } from 'express';
import { CurrentAuth } from '../common/decorators/auth.decorators';
import type { AuthContext } from '../auth/auth.types';
import { SessionService } from '../auth/session.service';
import { ZodValidationPipe } from '../common/validation/zod-validation.pipe';
import { acceptInvitationSchema } from './dto/organization.dto';
import { OrganizationsService } from './organizations.service';

@Controller('invitations')
export class InvitationsController {
  constructor(
    private readonly organizations: OrganizationsService,
    private readonly sessions: SessionService,
  ) {}
  @Post('accept')
  @HttpCode(200)
  async accept(
    @CurrentAuth() auth: AuthContext,
    @Body(new ZodValidationPipe(acceptInvitationSchema)) input: { token: string },
    @Res({ passthrough: true }) response: Response,
  ) {
    const result = await this.organizations.acceptInvitation(
      auth,
      auth.session.id,
      input.token,
    );
    this.sessions.cookies.setSession(response, result.token, result.csrfToken, result.expiresAt);
    return {
      organization: result.organization,
      role: result.role,
      permissions: result.permissions,
      csrfToken: result.csrfToken,
      expiresAt: result.expiresAt,
    };
  }
}
