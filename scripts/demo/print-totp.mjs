#!/usr/bin/env node
/**
 * Prints the current 6-digit TOTP code for the demo owner account.
 * Reads the secret saved by seed-demo.mjs (scripts/demo/.demo-mfa, mode 600).
 */
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { DEMO } from './lib.mjs';

const TOTP_PATH =
  process.env.TOTP_PATH ??
  new URL('../../apps/control-api/dist/common/crypto/totp.js', import.meta.url);

const { generateTotpCode } = await import(pathToFileURL(TOTP_PATH.pathname).href);

let saved;
try {
  saved = JSON.parse(readFileSync(DEMO.secretFile, 'utf8'));
} catch {
  console.error(
    `No demo MFA secret at ${DEMO.secretFile}. Run "node scripts/demo/seed-demo.mjs" first.`,
  );
  process.exit(1);
}

const code = generateTotpCode(saved.secret);
const secondsLeft = 30 - (Math.floor(Date.now() / 1000) % 30);
console.log(`account : ${saved.email}`);
console.log(`code    : ${code}`);
console.log(`valid   : ~${secondsLeft}s remaining`);
