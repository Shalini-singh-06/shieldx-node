import {
  generateRecoveryCodes,
  generateTotpCode,
  generateTotpSecret,
  hashRecoveryCode,
  normalizeRecoveryCode,
  verifyTotpCode,
} from '../src/common/crypto/totp';
import { hashPassword, verifyPassword } from '../src/common/crypto/password';
import { SecretBox } from '../src/common/crypto/secret-box';
import { hmacToken, randomToken, timingSafeStringEqual } from '../src/common/crypto/tokens';

describe('password hashing', () => {
  it('produces an Argon2id digest that verifies the original password', async () => {
    const digest = await hashPassword('CorrectHorseBatteryStaple9');
    expect(digest).toMatch(/^\$argon2id\$/);
    await expect(verifyPassword(digest, 'CorrectHorseBatteryStaple9')).resolves.toBe(true);
    await expect(verifyPassword(digest, 'WrongPassword123')).resolves.toBe(false);
  });

  it('fails closed when the digest is malformed', async () => {
    await expect(verifyPassword('not-a-hash', 'anything')).resolves.toBe(false);
  });
});

describe('token helpers', () => {
  it('generates unpredictable tokens', () => {
    const first = randomToken(32);
    const second = randomToken(32);
    expect(first).not.toBe(second);
    expect(first.length).toBeGreaterThan(30);
  });

  it('hashes tokens with the configured pepper', () => {
    expect(hmacToken('abc', 'pepper-one')).not.toBe(hmacToken('abc', 'pepper-two'));
    expect(timingSafeStringEqual('same', 'same')).toBe(true);
    expect(timingSafeStringEqual('same', 'different')).toBe(false);
  });
});

describe('TOTP', () => {
  it('accepts the current code and rejects stale codes', () => {
    const secret = generateTotpSecret();
    const now = Date.now();
    const current = generateTotpCode(secret, now);
    expect(verifyTotpCode(secret, current)).toBe(true);
    const stale = generateTotpCode(secret, now - 5 * 60_000);
    // The verification window is +/- one step, so a five-minute-old code fails.
    expect(verifyTotpCode(secret, stale)).toBe(false);
  });

  it('rejects malformed codes', () => {
    const secret = generateTotpSecret();
    expect(verifyTotpCode(secret, 'abcdef')).toBe(false);
    expect(verifyTotpCode(secret, '12345')).toBe(false);
  });
});

describe('recovery codes', () => {
  it('normalizes formatted codes before hashing', () => {
    const [code] = generateRecoveryCodes(1);
    expect(code).toBeDefined();
    const formatted = code!.replace(/-/g, '').toLowerCase();
    expect(hashRecoveryCode(formatted)).toBe(hashRecoveryCode(code!));
    expect(normalizeRecoveryCode('ab-cd ef')).toBe('ABCDEF');
  });
});

describe('SecretBox', () => {
  it('round-trips secrets and detects tampering', () => {
    const box = new SecretBox('unit-test-key-material-that-is-long-enough');
    const encrypted = box.encrypt('JBSWY3DPEHPK3PXP');
    expect(encrypted).not.toContain('JBSWY3DPEHPK3PXP');
    expect(box.decrypt(encrypted)).toBe('JBSWY3DPEHPK3PXP');

    const parts = encrypted.split(':');
    const tampered = [...parts.slice(0, 3), `${parts[3]}x`].join(':');
    expect(() => box.decrypt(tampered)).toThrow();
  });

  it('rejects payloads encrypted with a different key', () => {
    const first = new SecretBox('unit-test-key-material-that-is-long-enough');
    const second = new SecretBox('a-different-key-material-that-is-long');
    expect(() => second.decrypt(first.encrypt('secret-value'))).toThrow();
  });
});
