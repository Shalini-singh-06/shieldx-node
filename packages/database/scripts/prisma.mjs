// Run Prisma migrations as the schema-owner/admin role.
//
// After the RLS hardening, the runtime services connect as a non-superuser
// role (DATABASE_URL). That role deliberately lacks DDL privileges, so
// migrations must use ADMIN_DATABASE_URL when it is present. When it is not,
// we fall back to DATABASE_URL, which preserves the old single-URL setup.
//
// Usage: node scripts/prisma.mjs migrate deploy
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { config } from 'dotenv';

const here = dirname(fileURLToPath(import.meta.url));
config({ path: resolve(here, '../../../.env') });

if (process.env.ADMIN_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.ADMIN_DATABASE_URL;
}

const result = spawnSync('prisma', process.argv.slice(2), {
  stdio: 'inherit',
  env: process.env,
  shell: process.platform === 'win32',
});

process.exit(result.status ?? 1);
