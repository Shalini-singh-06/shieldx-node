#!/usr/bin/env node
/**
 * Live health smoke test for a locally running ShieldX stack.
 * Exits non-zero if any expected endpoint is unreachable or unhealthy.
 */
const targets = [
  { name: 'control-api', url: process.env.CONTROL_API_HEALTH_URL ?? 'http://localhost:3000/health/ready' },
  { name: 'event-processor', url: process.env.EVENT_PROCESSOR_HEALTH_URL ?? 'http://localhost:3001/health/ready' },
  { name: 'ai-service', url: process.env.AI_SERVICE_HEALTH_URL ?? 'http://localhost:8000/health/ready' },
  { name: 'gateway', url: process.env.GATEWAY_HEALTH_URL ?? 'http://localhost:8080/readyz' },
];

async function check(target) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const response = await fetch(target.url, {
      signal: controller.signal,
      headers: { accept: 'application/json' },
    });
    const body = await response.text();
    let parsed;
    try {
      parsed = JSON.parse(body);
    } catch {
      parsed = undefined;
    }

    if (!response.ok) {
      return { ...target, ok: false, detail: `HTTP ${response.status}: ${body.slice(0, 200)}` };
    }
    if (parsed && parsed.status !== 'ok') {
      return { ...target, ok: false, detail: `status=${parsed.status}` };
    }
    return { ...target, ok: true, detail: parsed?.status ?? 'ok' };
  } catch (error) {
    return { ...target, ok: false, detail: error instanceof Error ? error.message : String(error) };
  } finally {
    clearTimeout(timeout);
  }
}

const results = await Promise.all(targets.map(check));
let failed = 0;

for (const result of results) {
  const marker = result.ok ? 'PASS' : 'FAIL';
  console.log(`${marker} ${result.name} ${result.url} -> ${result.detail}`);
  if (!result.ok) {
    failed += 1;
  }
}

if (failed > 0) {
  console.error(`\n${failed} health check(s) failed. Start the stack before running this smoke test.`);
  process.exitCode = 1;
} else {
  console.log('\nAll health checks passed.');
}
