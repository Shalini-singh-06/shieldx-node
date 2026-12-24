export interface RetryOptions {
  attempts: number;
  baseDelayMs: number;
  maxDelayMs?: number;
  /** Injectable for tests. Defaults to a real timer. */
  sleep?: (ms: number) => Promise<void>;
  onRetry?: (error: unknown, attempt: number, delayMs: number) => void;
}

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * Retries a transient operation with exponential backoff and full jitter.
 * The final error is re-thrown so callers can dead-letter the payload.
 */
export async function withRetry<T>(operation: () => Promise<T>, options: RetryOptions): Promise<T> {
  const attempts = Math.max(1, options.attempts);
  const sleep = options.sleep ?? defaultSleep;
  let lastError: unknown;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      return await operation();
    } catch (error) {
      lastError = error;
      if (attempt === attempts - 1) {
        break;
      }
      const ceiling = Math.min(
        options.maxDelayMs ?? 30_000,
        options.baseDelayMs * 2 ** attempt,
      );
      const delay = Math.max(1, Math.round(Math.random() * ceiling));
      options.onRetry?.(error, attempt + 1, delay);
      await sleep(delay);
    }
  }
  throw lastError instanceof Error ? lastError : new Error('Operation failed after retries');
}
