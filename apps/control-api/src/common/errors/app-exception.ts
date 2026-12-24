import { HttpException, HttpStatus } from '@nestjs/common';

export type ErrorCode =
  | 'VALIDATION_ERROR'
  | 'AUTHENTICATION_REQUIRED'
  | 'INVALID_CREDENTIALS'
  | 'EMAIL_NOT_VERIFIED'
  | 'ACCOUNT_DISABLED'
  | 'MFA_REQUIRED'
  | 'MFA_SETUP_REQUIRED'
  | 'MFA_INVALID_CODE'
  | 'MFA_ALREADY_ENABLED'
  | 'MFA_NOT_ENABLED'
  | 'CSRF_INVALID'
  | 'FORBIDDEN'
  | 'ORGANIZATION_NOT_FOUND'
  | 'ORGANIZATION_CONTEXT_MISMATCH'
  | 'MEMBERSHIP_NOT_FOUND'
  | 'MEMBERSHIP_SUSPENDED'
  | 'ROLE_ESCALATION_FORBIDDEN'
  | 'LAST_OWNER_REQUIRED'
  | 'INVITATION_INVALID'
  | 'INVITATION_EMAIL_MISMATCH'
  | 'SESSION_NOT_FOUND'
  | 'TOKEN_INVALID'
  | 'TOKEN_EXPIRED'
  | 'EMAIL_ALREADY_REGISTERED'
  | 'SLUG_ALREADY_TAKEN'
  | 'ONBOARDING_ORGANIZATION_INCOMPLETE'
  | 'ONBOARDING_PROFILE_INCOMPLETE'
  | 'ONBOARDING_STEP_REQUIRED'
  | 'LOGIN_THROTTLED'
  | 'RATE_LIMITED'
  | 'DEPENDENCY_UNAVAILABLE'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'AI_SERVICE_UNAVAILABLE'
  | 'INTERNAL_ERROR';

export class AppException extends HttpException {
  constructor(
    readonly code: ErrorCode,
    message: string,
    status: number = HttpStatus.BAD_REQUEST,
    readonly details?: unknown,
  ) {
    super({ code, message, details }, status);
  }
}

export const errors = {
  validation: (details?: unknown) =>
    new AppException('VALIDATION_ERROR', 'Request validation failed', 422, details),
  badRequest: (message: string, details?: unknown) =>
    new AppException('VALIDATION_ERROR', message, 400, details),
  authenticationRequired: () =>
    new AppException('AUTHENTICATION_REQUIRED', 'Authentication is required', 401),
  invalidCredentials: () =>
    new AppException('INVALID_CREDENTIALS', 'Invalid email or password', 401),
  emailNotVerified: () =>
    new AppException('EMAIL_NOT_VERIFIED', 'Verify your email address before signing in', 403),
  accountDisabled: () =>
    new AppException('ACCOUNT_DISABLED', 'This account has been disabled', 403),
  mfaRequired: () =>
    new AppException(
      'MFA_REQUIRED',
      'Multi-factor authentication must be enabled and verified for this action',
      403,
    ),
  mfaSetupRequired: () =>
    new AppException(
      'MFA_SETUP_REQUIRED',
      'This role requires MFA. Complete MFA setup before continuing',
      403,
    ),
  mfaInvalid: () => new AppException('MFA_INVALID_CODE', 'Invalid authentication code', 401),
  csrfInvalid: () => new AppException('CSRF_INVALID', 'CSRF validation failed', 403),
  forbidden: (message = 'You do not have permission to perform this action') =>
    new AppException('FORBIDDEN', message, 403),
  organizationNotFound: () =>
    new AppException('ORGANIZATION_NOT_FOUND', 'Organization not found', 404),
  contextMismatch: () =>
    new AppException(
      'ORGANIZATION_CONTEXT_MISMATCH',
      'Active organization does not match the requested organization',
      403,
    ),
  membershipSuspended: () =>
    new AppException('MEMBERSHIP_SUSPENDED', 'Organization membership is suspended', 403),
  lastOwner: () =>
    new AppException('LAST_OWNER_REQUIRED', 'An organization must keep at least one owner', 409),
  invitationInvalid: () =>
    new AppException('INVITATION_INVALID', 'Invitation is invalid or has expired', 400),
  tokenInvalid: () => new AppException('TOKEN_INVALID', 'Token is invalid or already used', 400),
  conflict: (message: string) => new AppException('CONFLICT', message, 409),
  rateLimited: (retryAfterSeconds = 60, message = 'Ingestion rate limit exceeded') =>
    new AppException('RATE_LIMITED', message, 429, { retryAfterSeconds }),
  dependencyUnavailable: (retryAfterSeconds = 5) =>
    new AppException(
      'DEPENDENCY_UNAVAILABLE',
      'A required dependency is temporarily unavailable, retry shortly',
      503,
      { retryAfterSeconds },
    ),
  notFound: (message = 'Resource not found') => new AppException('NOT_FOUND', message, 404),
};
