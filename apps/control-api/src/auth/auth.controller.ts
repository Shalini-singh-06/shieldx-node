import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Post,
  Req,
  Res,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { CurrentAuth, AllowPartialSession, Public } from '../common/decorators/auth.decorators';
import { errors } from '../common/errors/app-exception';
import { ZodValidationPipe } from '../common/validation/zod-validation.pipe';
import { isUuid } from '../common/validation/uuid';
import type { AuthContext } from './auth.types';
import { AuthService, type AuthenticatedResult } from './auth.service';
import type { RequestMeta } from './auth.service';
import {
  forgotPasswordSchema,
  loginSchema,
  mfaDisableSchema,
  mfaEnableSchema,
  mfaVerifySchema,
  registerSchema,
  resendVerificationSchema,
  resetPasswordSchema,
  verifyEmailSchema,
  type LoginInput,
  type RegisterInput,
  type ResetPasswordInput,
} from './dto/auth.dto';
import { SessionService } from './session.service';

function metaFrom(request: Request): RequestMeta {
  return {
    ipAddress: request.ip ?? null,
    userAgent: request.headers['user-agent']?.slice(0, 512) ?? null,
  };
}

@Controller('auth')
export class AuthController {
  constructor(
    private readonly auth: AuthService,
    private readonly sessions: SessionService,
  ) {}
  @Public()
  @Post('register')
  @HttpCode(201)
  register(@Body(new ZodValidationPipe(registerSchema)) input: RegisterInput, @Req() request: Request) {
    return this.auth.register(input, metaFrom(request));
  }
  @Public()
  @Post('login')
  @HttpCode(200)
  async login(
    @Body(new ZodValidationPipe(loginSchema)) input: LoginInput,
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ) {
    const result = await this.auth.login(input, metaFrom(request));
    if (result.status === 'mfa_challenge') {
      this.sessions.cookies.setMfaChallenge(
        response,
        result.challengeToken,
        Math.max(0, result.challengeExpiresAt.getTime() - Date.now()),
      );
      return {
        mfaRequired: true,
        challengeExpiresAt: result.challengeExpiresAt,
      };
    }
    return this.completeAuthentication(result, response);
  }
  @Public()
  @Post('mfa/verify')
  @HttpCode(200)
  async verifyMfa(
    @Body(new ZodValidationPipe(mfaVerifySchema)) input: { code: string },
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ) {
    const challenge = this.sessions.cookies.readMfaChallenge(request);
    const result = await this.auth.verifyMfaChallenge(
      challenge,
      input.code,
      metaFrom(request),
    );
    this.sessions.cookies.clearMfaChallenge(response);
    return this.completeAuthentication(result, response);
  }
  @Public()
  @Post('email/verify')
  @HttpCode(200)
  verifyEmail(@Body(new ZodValidationPipe(verifyEmailSchema)) input: { token: string }) {
    return this.auth.verifyEmail(input.token);
  }
  @Public()
  @Post('email/resend')
  @HttpCode(202)
  resendVerification(@Body(new ZodValidationPipe(resendVerificationSchema)) input: { email: string }) {
    return this.auth.resendVerification(input.email);
  }
  @Public()
  @Post('password/forgot')
  @HttpCode(202)
  forgotPassword(@Body(new ZodValidationPipe(forgotPasswordSchema)) input: { email: string }) {
    return this.auth.forgotPassword(input);
  }
  @Public()
  @Post('password/reset')
  @HttpCode(200)
  async resetPassword(
    @Body(new ZodValidationPipe(resetPasswordSchema)) input: ResetPasswordInput,
    @Res({ passthrough: true }) response: Response,
  ) {
    const result = await this.auth.resetPassword(input.token, input.password);
    this.sessions.cookies.clearSession(response);
    return result;
  }
  @AllowPartialSession()
  @Post('logout')
  @HttpCode(200)
  async logout(
    @CurrentAuth() auth: AuthContext,
    @Res({ passthrough: true }) response: Response,
  ) {
    const result = await this.auth.logout(auth.session.id);
    this.sessions.cookies.clearSession(response);
    return result;
  }
  @AllowPartialSession()
  @Get('me')
  me(@CurrentAuth() auth: AuthContext) {
    return this.auth.me(auth.user.id, auth.session.id);
  }
  @AllowPartialSession()
  @Post('mfa/setup')
  @HttpCode(200)
  setupMfa(@CurrentAuth() auth: AuthContext) {
    return this.auth.setupMfa(auth.user.id);
  }
  @AllowPartialSession()
  @Post('mfa/enable')
  @HttpCode(200)
  async enableMfa(
    @CurrentAuth() auth: AuthContext,
    @Body(new ZodValidationPipe(mfaEnableSchema)) input: { code: string },
    @Res({ passthrough: true }) response: Response,
  ) {
    const result = await this.auth.enableMfa(auth.user.id, auth.session.id, input.code);
    this.sessions.cookies.setSession(
      response,
      result.token,
      result.csrfToken,
      result.expiresAt,
    );
    return {
      mfaEnabled: true,
      recoveryCodes: result.recoveryCodes,
      csrfToken: result.csrfToken,
      expiresAt: result.expiresAt,
    };
  }
  @Post('mfa/disable')
  @HttpCode(200)
  async disableMfa(
    @CurrentAuth() auth: AuthContext,
    @Body(new ZodValidationPipe(mfaDisableSchema)) input: { password: string; code: string },
    @Res({ passthrough: true }) response: Response,
  ) {
    const result = await this.auth.disableMfa(
      auth.user.id,
      auth.session.id,
      input.password,
      input.code,
    );
    this.sessions.cookies.setSession(
      response,
      result.token,
      result.csrfToken,
      result.expiresAt,
    );
    return {
      mfaEnabled: false,
      csrfToken: result.csrfToken,
      expiresAt: result.expiresAt,
    };
  }
  @Get('login-history')
  loginHistory(@CurrentAuth() auth: AuthContext) {
    return this.auth.loginHistory(auth.user.id);
  }
  @Get('sessions')
  async listSessions(@CurrentAuth() auth: AuthContext) {
    const sessions = await this.sessions.listForUser(auth.user.id);
    return sessions.map((session) => ({
      id: session.id,
      current: session.id === auth.session.id,
      activeOrganizationId: session.activeOrganizationId,
      mfaVerified: session.mfaVerified,
      ipAddress: session.ipAddress,
      userAgent: session.userAgent,
      createdAt: session.createdAt,
      lastUsedAt: session.lastUsedAt,
      expiresAt: session.expiresAt,
    }));
  }
  @Delete('sessions/:sessionId')
  async revokeSession(
    @CurrentAuth() auth: AuthContext,
    @Param('sessionId') sessionId: string,
  ) {
    if (!isUuid(sessionId)) {
      throw errors.notFound('Session not found');
    }
    const session = await this.sessions.findOwned(auth.user.id, sessionId);
    if (!session) {
      throw errors.notFound('Session not found');
    }
    await this.sessions.revoke(sessionId, 'user_revoked');
    return { revoked: true };
  }

  private completeAuthentication(result: AuthenticatedResult, response: Response) {
    this.sessions.cookies.setSession(
      response,
      result.token,
      result.csrfToken,
      result.expiresAt,
    );
    return {
      user: result.user,
      activeOrganization: result.activeOrganization,
      mfaSetupRequired: result.mfaSetupRequired,
      csrfToken: result.csrfToken,
      expiresAt: result.expiresAt,
    };
  }
}
