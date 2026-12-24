import path from 'node:path';
import dotenv from 'dotenv';
import { createPrismaClient, createRedisClient } from '@shieldx/database';
import { buildGatewayPolicySnapshot } from './gateway-policy.snapshot';

/**
 * One-shot gateway policy publisher for local verification.
 *
 * Usage:
 *   DATABASE_URL=... REDIS_URL=... npx tsx src/gateway/publish-once.ts
 *
 * Existing environment variables win over .env so a local test database can be
 * selected without editing the checked-in defaults.
 */
async function main(): Promise<void> {
  dotenv.config({ path: path.resolve(__dirname, '../../../../.env') });

  const databaseUrl = process.env.DATABASE_URL;
  const redisUrl = process.env.REDIS_URL;
  const key = process.env.GATEWAY_POLICY_KEY ?? 'shieldx:gateway:policy-snapshot';

  if (!databaseUrl) {
    throw new Error('DATABASE_URL is required');
  }
  if (!redisUrl) {
    throw new Error('REDIS_URL is required');
  }

  const prisma = createPrismaClient({ databaseUrl });
  const redis = createRedisClient({ url: redisUrl });

  try {
    await redis.connect();
    const { snapshot, rejected } = await buildGatewayPolicySnapshot(prisma);
    await redis.set(key, JSON.stringify(snapshot));
    process.stdout.write(
      `${JSON.stringify({
        key,
        hosts: Object.keys(snapshot.policies).length,
        rejected: rejected.length,
        generatedAt: snapshot.generatedAt,
      })}\n`,
    );
  } finally {
    await redis.quit().catch(() => redis.disconnect());
    await prisma.$disconnect();
  }
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'unknown failure';
  process.stderr.write(`gateway policy publish failed: ${message}\n`);
  process.exitCode = 1;
});
