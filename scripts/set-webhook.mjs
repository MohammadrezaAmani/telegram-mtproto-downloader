#!/usr/bin/env node
/**
 * Register (or inspect) the Telegram webhook for the uploader bot.
 *
 *   npm run set-webhook -- https://dl.example.com    # register + verify
 *   npm run set-webhook -- --info                    # just print webhook info
 *
 * Reads TELEGRAM_BOT_TOKEN and TELEGRAM_WEBHOOK_SECRET from the environment
 * or from a .dev.vars file in the repo root (environment wins). The bot
 * token is never printed; it is only used in the outbound Bot API URLs.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function loadDevVars() {
  let text;
  try {
    text = readFileSync(join(ROOT, '.dev.vars'), 'utf8');
  } catch {
    return {};
  }
  const out = {};
  for (const line of text.split('\n')) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*"?(.*?)"?\s*$/);
    if (m) out[m[1]] = m[2];
  }
  return out;
}

const devVars = loadDevVars();
const token = process.env.TELEGRAM_BOT_TOKEN ?? devVars.TELEGRAM_BOT_TOKEN;
const secret = process.env.TELEGRAM_WEBHOOK_SECRET ?? devVars.TELEGRAM_WEBHOOK_SECRET;

function fail(msg) {
  console.error(`set-webhook: ${msg}`);
  process.exit(1);
}

if (!token || !/^\d+:[A-Za-z0-9_-]{30,60}$/.test(token)) {
  fail('TELEGRAM_BOT_TOKEN is missing or malformed — set it in .dev.vars or the environment');
}
// Telegram requires secret_token to be 1-256 chars of A-Z a-z 0-9 _ -.
if (!secret || !/^[A-Za-z0-9_-]{16,256}$/.test(secret)) {
  fail(
    'TELEGRAM_WEBHOOK_SECRET is missing or malformed — generate one with ' +
      '`openssl rand -hex 32`, set it in .dev.vars, and bind it in production with ' +
      '`npx wrangler secret put TELEGRAM_WEBHOOK_SECRET`',
  );
}

async function callApi(method, body) {
  const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body ?? {}),
  });
  const json = await res.json().catch(() => ({}));
  return { status: res.status, ok: json.ok === true, result: json.result, description: json.description ?? null };
}

const args = process.argv.slice(2);
const infoOnly = args.includes('--info');
let publicUrl = null;
if (!infoOnly) {
  publicUrl = args.find((a) => !a.startsWith('-')) ?? null;
  if (!publicUrl) {
    fail('usage: npm run set-webhook -- https://dl.example.com   (or: npm run set-webhook -- --info)');
  }
  if (!/^https:\/\//.test(publicUrl)) {
    fail('the public URL must start with https://');
  }
  publicUrl = publicUrl.replace(/\/+$/, '');
}

if (publicUrl !== null) {
  const r = await callApi('setWebhook', {
    url: `${publicUrl}/webhook`,
    secret_token: secret,
    allowed_updates: ['message'],
  });
  if (!r.ok) fail(`setWebhook failed: ${r.description ?? 'unknown error'}`);
  console.log(`setWebhook: ok — Telegram will POST message updates to ${publicUrl}/webhook`);
}

const info = await callApi('getWebhookInfo');
if (!info.ok) fail(`getWebhookInfo failed: ${info.description ?? 'unknown error'}`);
const r = info.result ?? {};
console.log('getWebhookInfo:');
console.log(`  url:                   ${r.url ?? '(none)'}`);
console.log(`  pending updates:       ${r.pending_update_count ?? 0}`);
console.log(`  max connections:       ${r.max_connections ?? 'default'}`);
console.log(`  allowed updates:       ${JSON.stringify(r.allowed_updates ?? [])}`);
if (r.last_error_date) {
  // last_error_message comes from Telegram and cannot contain our secrets.
  console.log(`  last delivery error:   ${r.last_error_message ?? 'unknown'} (at ${r.last_error_date})`);
} else {
  console.log('  last delivery error:   none');
}
