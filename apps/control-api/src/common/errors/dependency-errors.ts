import { AppException } from './app-exception';

const NODE_DEPENDENCY_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'EPIPE',
  'ETIMEDOUT',
  'ENOTFOUND',
  'EAI_AGAIN',
  'NR_CLOSED',
  'CONNECTION_BROKEN',
]);

const PRISMA_DEPENDENCY_CODES = new Set([
  'P1001', // can't reach the database server
  'P1002', // database server timed out
  'P1008', // operation timed out
  'P1017', // server closed the connection
  'P2024', // connection pool timeout
]);

/**
 * Phase 15 S-05: distinguishes "a dependency is down" (report 503 so the
 * gateway retries later) from "this request is invalid" (report 4xx).
 *
 * Detection is deliberately conservative: an unknown error stays a 500 so it
 * is not silently reclassified as a transient outage.
 */
export function isDependencyUnavailable(error: unknown): boolean {
  if (error instanceof AppException || !(error instanceof Error)) {
    return false;
  }

  const code = (error as { code?: unknown }).code;
  if (typeof code === 'string') {
    if (NODE_DEPENDENCY_CODES.has(code) || PRISMA_DEPENDENCY_CODES.has(code)) {
      return true;
    }
  }

  if (error.name === 'MaxRetriesPerRequestError') {
    return true;
  }

  // ioredis reports a closed connection with this message pattern.
  if (/connection is closed|stream isn't writeable|ECONNREFUSED/i.test(error.message)) {
    return true;
  }

  return false;
}
