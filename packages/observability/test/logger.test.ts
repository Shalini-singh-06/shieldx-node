import { Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { createLogger, isValidRequestId, resolveRequestId } from '../src';

class MemoryStream extends Writable {
  readonly lines: string[] = [];

  override _write(
    chunk: Buffer,
    _encoding: BufferEncoding,
    callback: (error?: Error | null) => void,
  ): void {
    this.lines.push(chunk.toString('utf8'));
    callback();
  }
}

describe('structured logging', () => {
  it('emits service metadata and redacts sensitive fields', () => {
    const destination = new MemoryStream();
    const logger = createLogger({
      service: 'test-service',
      environment: 'test',
      version: '0.1.0',
      destination,
    });

    logger.info(
      { password: 'not-a-real-password', authorization: 'Bearer not-a-real-token' },
      'redaction test',
    );

    const record = JSON.parse(destination.lines[0] ?? '{}');
    expect(record.service).toBe('test-service');
    expect(record.level).toBe('info');
    expect(record.password).toBe('[REDACTED]');
    expect(record.authorization).toBe('[REDACTED]');
  });

  it('validates request ids before propagating them', () => {
    expect(isValidRequestId('req_12345678')).toBe(true);
    expect(isValidRequestId('bad id with spaces')).toBe(false);
  });

  it('reuses a valid incoming request id', () => {
    const request = { headers: { 'x-request-id': 'req_abcdefgh' } } as never;
    expect(resolveRequestId(request)).toBe('req_abcdefgh');
  });

  it('generates a new request id when none is supplied', () => {
    const generated = resolveRequestId({ headers: {} } as never);
    expect(isValidRequestId(generated)).toBe(true);
  });
});
