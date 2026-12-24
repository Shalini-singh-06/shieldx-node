#!/usr/bin/env node
// End-to-end verification of the seeded demo dataset through the real control API.
// Run after `node scripts/demo/seed-demo.mjs` with the API listening on :3000.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { DEMO, ApiClient, log } from './lib.mjs';

const ROOT = new URL('../../', import.meta.url);
const { generateTotpCode } = await import(
  pathToFileURL(new URL('../../apps/control-api/dist/common/crypto/totp.js', import.meta.url).pathname).href
);

const saved = JSON.parse(readFileSync(DEMO.secretFile, 'utf8'));
const client = new ApiClient('verify');

let failures = 0;
function check(label, actual, expected) {
  const ok = typeof expected === 'function' ? expected(actual) : actual === expected;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}: ${JSON.stringify(actual)}${ok ? '' : ` (expected ${expected})`}`);
  if (!ok) failures += 1;
  return ok;
}

async function get(path) {
  const res = await client.request('GET', path);
  if (res.status !== 200) {
    throw new Error(`GET ${path} -> ${res.status} ${JSON.stringify(res.body).slice(0, 300)}`);
  }
  return res.body;
}

const login = await client.request('POST', '/api/auth/login', {
  email: DEMO.ownerEmail,
  password: DEMO.password,
});
check('owner login status', login.status, 200);
check('mfa required', login.body?.mfaRequired, true);

const verify = await client.request('POST', '/api/auth/mfa/verify', {
  code: generateTotpCode(saved.secret),
});
check('mfa verify status', verify.status, 200);

const me = await get('/api/auth/me');
const orgId = me?.organization?.id ?? me?.activeOrganization?.id ?? me?.session?.activeOrganizationId;
if (!orgId) {
  console.log('me payload:', JSON.stringify(me).slice(0, 800));
  throw new Error('no active organization id in /auth/me');
}
check('active org slug', me?.organization?.slug ?? me?.activeOrganization?.slug, DEMO.orgSlug);

const base = `/api/organizations/${orgId}`;
const incidents = await get(`${base}/incidents?limit=100`);
check('incident total', incidents.total ?? incidents.items?.length, 3);
const titles = (incidents.items ?? []).map((i) => i.title).sort();
console.log('incident titles:', titles.join(' | '));
const statuses = (incidents.items ?? []).map((i) => `${i.severity}:${i.status}`).sort();
console.log('incident severity:status:', statuses.join(' | '));

const events = await get(`${base}/events?limit=200`);
check('event total', events.total ?? events.items?.length, 48);
const actions = {};
for (const e of events.items ?? []) actions[e.action] = (actions[e.action] ?? 0) + 1;
console.log('event actions:', JSON.stringify(actions));
check('events simulated labelled', (events.items ?? []).every((e) => e.simulated === true), true);

const overview = await get(`${base}/analytics/overview?days=1`);
console.log('analytics overview events:', JSON.stringify(overview.events));
console.log('analytics overview incidents:', JSON.stringify(overview.incidents));
check('overview total events', overview.events?.total ?? overview.events?.events, 48);

const websites = await get(`${base}/websites`);
const websiteItems = websites.items ?? websites;
check('website count', Array.isArray(websiteItems) ? websiteItems.length : websites.total, 2);

const waf = await get(`${base}/waf-rules`);
check('waf rule count', waf.total ?? waf.items?.length, 2);

const apiOverview = await get(`${base}/api-security/overview`);
console.log('api-security overview keys:', Object.keys(apiOverview).join(','));
const endpoints = await get(`${base}/api-security/endpoints?limit=200`);
check('api endpoints count', endpoints.total ?? endpoints.items?.length, 8);
const findings = await get(`${base}/api-security/findings`);
check('api findings count', findings.total ?? findings.items?.length, 4);
const specs = await get(`${base}/api-security/specifications`);
check('api specifications count', specs.total ?? specs.items?.length, 1);

const ai = await get(`${base}/ai/analyses?limit=20`);
check('ai analyses count', ai.total ?? ai.items?.length, 2);
const recs = await get(`${base}/ai/recommendations`);
const recItems = recs.items ?? recs;
check('pending ai recommendations', (Array.isArray(recItems) ? recItems : []).filter((r) => r.status === 'PENDING_APPROVAL').length, 3);

const notifications = await get(`${base}/notifications`);
check('notifications exist', notifications.total ?? notifications.items?.length, (n) => n > 0);

const billing = await get(`${base}/billing/subscription`);
check('billing plan', billing.plan ?? billing.subscription?.plan, (p) => Boolean(p));
const invoices = await get(`${base}/billing/invoices`);
check('invoice count', invoices.total ?? invoices.items?.length, 2);

const integrations = await get(`${base}/integrations`);
check('integration count', integrations.total ?? integrations.items?.length, 3);

const members = await get(`${base}/members`);
check('member count', members.total ?? members.items?.length, 3);

const roles = await get(`${base}/roles`);
console.log('roles:', (roles.items ?? roles).map?.((r) => r.name).join(', ') ?? 'n/a');

const audit = await get(`${base}/audit-logs?limit=100`);
check('audit log count', audit.total ?? audit.items?.length, 14);

const health = await get(`${base}/security-health/overview`);
check('security-health score present', health.score, (s) => typeof s === 'number');

console.log(`\n${failures === 0 ? 'ALL DEMO CHECKS PASSED' : `${failures} DEMO CHECK(S) FAILED`}`);
process.exitCode = failures === 0 ? 0 : 1;
