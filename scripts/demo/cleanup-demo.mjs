#!/usr/bin/env node
/**
 * Removes the demo environment created by seed-demo.mjs.
 *
 * Deletes the demo organization (cascading all tenant rows), the three demo
 * users, their login history and the local TOTP secret file. The real local
 * account and its organization are left untouched.
 */
import { existsSync, unlinkSync } from 'node:fs';
import { DEMO, log, psql, q, removeDemoData, demoCounts } from './lib.mjs';

removeDemoData();
log('demo organization and demo users deleted');

if (existsSync(DEMO.secretFile)) {
  unlinkSync(DEMO.secretFile);
  log('TOTP secret file deleted');
}

const leftovers = psql(
  `SELECT count(*) FROM users WHERE email IN (${[DEMO.ownerEmail, DEMO.analystEmail, DEMO.viewerEmail]
    .map(q)
    .join(', ')});`,
);
if (Number(leftovers) !== 0) {
  console.error(`cleanup incomplete: ${leftovers} demo users still present`);
  process.exitCode = 1;
}

const [users, organizations, members, websites, events, incidents, waf, specs, reports, ai] =
  demoCounts();

console.log('\nCurrent database state:');
console.log(`  users=${users} organizations=${organizations} members=${members}`);
console.log(
  `  websites=${websites} events=${events} incidents=${incidents} waf_rules=${waf} api_specs=${specs} reports=${reports} ai_analyses=${ai}`,
);

const demoOrgLeft = Number(
  psql(`SELECT count(*) FROM organizations WHERE slug = ${q(DEMO.orgSlug)};`),
);

if (users !== 1 || organizations !== 1 || members !== 1 || demoOrgLeft !== 0) {
  console.error('\nunexpected baseline: expected exactly 1 real user/organization/membership');
  process.exitCode = 1;
} else if (websites + events + incidents + waf + specs + ai !== 0) {
  console.error('\nunexpected demo tenant rows remain after cleanup');
  process.exitCode = 1;
} else {
  // `reports` is not asserted to be zero: the real local workspace may already
  // own reports of its own, and those must never be removed by demo cleanup.
  console.log('\nCleanup verified: demo data removed, real local account untouched.');
}
