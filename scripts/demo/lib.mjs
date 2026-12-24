// Shared helpers for the local demo environment scripts.
// Local-only: talks to the control API on localhost and the local PostgreSQL.
import { execFileSync } from 'node:child_process';

export const BASE = process.env.BASE_URL ?? 'http://localhost:3000';
export const PSQL =
  process.env.PSQL_URL ?? 'postgresql://shieldx@127.0.0.1:55432/shieldx_test';

export const DEMO = {
  orgName: 'Northwind Commerce (Demo)',
  orgSlug: 'northwind-demo',
  ownerEmail: 'demo.owner@shieldx.local',
  analystEmail: 'demo.analyst@shieldx.local',
  viewerEmail: 'demo.viewer@shieldx.local',
  password: 'ShieldX-Demo-2026',
  secretFile: new URL('./.demo-mfa', import.meta.url).pathname,
};

export function psql(sql) {
  return execFileSync(
    'psql',
    [PSQL, '-v', 'ON_ERROR_STOP=1', '-At', '-c', sql],
    { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 },
  ).trim();
}

export function q(value) {
  return `'${String(value).replace(/'/g, "''")}'`;
}

export function json(value) {
  return `${q(JSON.stringify(value))}::jsonb`;
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class ApiClient {
  constructor(label = 'api') {
    this.label = label;
    this.jar = new Map();
  }

  cookieHeader() {
    return [...this.jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  storeCookies(res) {
    const list =
      typeof res.headers.getSetCookie === 'function'
        ? res.headers.getSetCookie()
        : [];
    for (const raw of list) {
      const [pair] = raw.split(';');
      const idx = pair.indexOf('=');
      if (idx > 0) this.jar.set(pair.slice(0, idx), pair.slice(idx + 1));
    }
  }

  async request(method, path, body, options = {}) {
    const headers = { accept: 'application/json' };
    if (this.jar.size) headers.cookie = this.cookieHeader();
    if (body !== undefined) headers['content-type'] = 'application/json';
    const csrf = this.jar.get('shieldx_csrf');
    if (csrf && method !== 'GET' && method !== 'HEAD') {
      headers['x-csrf-token'] = csrf;
    }
    if (options.headers) Object.assign(headers, options.headers);
    const res = await fetch(`${BASE}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: 'manual',
    });
    this.storeCookies(res);
    const text = await res.text();
    let parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    return { status: res.status, body: parsed };
  }

  expectStatus(res, expected, label) {
    const list = Array.isArray(expected) ? expected : [expected];
    if (!list.includes(res.status)) {
      throw new Error(
        `${label}: expected ${list.join('/')} got ${res.status} ${JSON.stringify(
          res.body,
        )?.slice(0, 400)}`,
      );
    }
    return res;
  }

  async login(email = DEMO.ownerEmail, password = DEMO.password) {
    return this.request('POST', '/api/auth/login', { email, password });
  }
}

export async function waitForApi() {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    try {
      const res = await fetch(`${BASE}/health/ready`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await sleep(1000);
  }
  throw new Error(`control API is not ready at ${BASE}`);
}

export function log(step, detail = '') {
  console.log(`ok  ${step}${detail ? ` — ${detail}` : ''}`);
}

export const DEMO_EMAILS = [
  DEMO.ownerEmail,
  DEMO.analystEmail,
  DEMO.viewerEmail,
];

function emailList() {
  return DEMO_EMAILS.map(q).join(', ');
}

/**
 * Removes the demo organization and its users. Safe to run repeatedly.
 *
 * `incident_timeline` is append-only and its DELETE trigger also blocks the
 * cascade from `organizations`, so the trigger is disabled for the duration of
 * this single transactional cleanup and re-enabled before COMMIT. This is
 * local demo teardown only; application code can never do this.
 */
export function removeDemoData() {
  psql(
    `BEGIN;` +
      `ALTER TABLE incident_timeline DISABLE TRIGGER incident_timeline_append_only;` +
      `DELETE FROM organizations WHERE slug = ${q(DEMO.orgSlug)};` +
      `ALTER TABLE incident_timeline ENABLE TRIGGER incident_timeline_append_only;` +
      `DELETE FROM login_audits WHERE email IN (${emailList()});` +
      `DELETE FROM users WHERE email IN (${emailList()});` +
      `COMMIT;`,
  );
}

export function demoCounts() {
  const row = psql(`select
    (select count(*) from users),
    (select count(*) from organizations),
    (select count(*) from organization_members),
    (select count(*) from websites),
    (select count(*) from security_events),
    (select count(*) from security_incidents),
    (select count(*) from waf_rules),
    (select count(*) from api_specifications),
    (select count(*) from reports),
    (select count(*) from ai_analyses);`);
  return row.split('|').map(Number);
}
