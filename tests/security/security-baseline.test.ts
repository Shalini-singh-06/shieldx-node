import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { policyDocumentSchema } from '../../packages/security-contracts/src';
import { controlApiEnvSchema, parseEnv } from '../../packages/shared-types/src';

const repoRoot = path.resolve(__dirname, '../..');

function walk(directory: string): string[] {
  return readdirSync(directory).flatMap((entry) => {
    const fullPath = path.join(directory, entry);
    return statSync(fullPath).isDirectory() ? walk(fullPath) : [fullPath];
  });
}

describe('security baseline', () => {
  it('validates the shipped baseline policy', () => {
    const raw = readFileSync(
      path.join(repoRoot, 'security/policies/baseline-monitor-policy.json'),
      'utf8',
    );
    const policy = policyDocumentSchema.parse(JSON.parse(raw));

    expect(policy.mode).toBe('monitor');
    expect(policy.rules.every((rule) => rule.enabled)).toBe(true);
  });

  it('keeps request fixtures clearly marked as inactive', () => {
    const fixtures = walk(path.join(repoRoot, 'security/test-fixtures/requests'));
    expect(fixtures.length).toBeGreaterThan(0);

    for (const fixturePath of fixtures) {
      const fixture = JSON.parse(readFileSync(fixturePath, 'utf8')) as {
        expectedActionInPhase1?: string;
      };
      expect(fixture.expectedActionInPhase1).toContain('none');
    }
  });

  it('ships only local placeholder database credentials', () => {
    const envExample = readFileSync(path.join(repoRoot, '.env.example'), 'utf8');
    expect(envExample).toContain('shieldx_local_only');
    expect(envExample).not.toMatch(/AKIA[0-9A-Z]{16}/);
    expect(envExample).not.toMatch(/-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/);
  });

  it('rejects a production-looking non-postgres database URL', () => {
    expect(() =>
      parseEnv(controlApiEnvSchema, {
        DATABASE_URL: 'mysql://root:password@db.example.com/prod',
        REDIS_URL: 'redis://localhost:6379/0',
      }),
    ).toThrow();
  });

  it('declares WAF inactive in gateway documentation', () => {
    const readme = readFileSync(path.join(repoRoot, 'security/coraza/README.md'), 'utf8');
    expect(readme).toContain('Status: not enabled');
    expect(readme.toLowerCase()).toContain('does not inspect or block traffic');
  });
});
