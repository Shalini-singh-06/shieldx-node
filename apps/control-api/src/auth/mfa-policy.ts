/**
 * Local-development escape hatch for MFA.
 *
 * When AUTH_MFA_DISABLED=true, privileged users can sign in and use the API
 * without completing a TOTP challenge. This is intended for local development
 * and demos only; it is hard-disabled whenever APP_ENV is "production" so a
 * misconfigured deployment can never weaken authentication.
 */
export function isMfaBypassEnabled(): boolean {
  if ((process.env.APP_ENV ?? 'development') === 'production') {
    return false;
  }
  return (process.env.AUTH_MFA_DISABLED ?? '').toLowerCase() === 'true';
}
