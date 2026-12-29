#!/usr/bin/env node
/**
 * Produce test fixtures: sends files of the target sizes to your test bot's
 * chat (as the bot itself, via the Bot API sendDocument), then reads them
 * back with getUpdates to capture the resulting Bot API file_id values.
 *
 * Usage:
 *   export TELEGRAM_BOT_TOKEN="123:abc..."
 *   export CHAT_ID="123456789"          # chat where the bot can post
 *   npm run fixtures
 *
 * The script prints .dev.vars lines you can paste into your .dev.vars, e.g.:
 *   TEST_FILE_ID_1MB="..."
 *   TEST_FILE_ID_20MB="..."
 *   TEST_FILE_ID_100MB="..."
 *
 * NOTE: file ids are minted per-download-session; regenerate if Telegram
 * starts returning FILE_REFERENCE_EXPIRED for old ones.
 */
import { writeFileSync, existsSync } from 'node:fs';
import { spawnSync } from 'node:child_process';

const token = process.env.TELEGRAM_BOT_TOKEN;
const chatId = process.env.CHAT_ID;
if (!token || !chatId) {
  console.error('TELEGRAM_BOT_TOKEN and CHAT_ID must be set (see README "Testing with a real bot").');
  process.exit(1);
}

const API = `https://api.telegram.org/bot${token}`;
const SIZES = [
  { label: '1MB', bytes: 1024 * 1024 },
  { label: '20MB', bytes: 20 * 1024 * 1024 },
  { label: '100MB', bytes: 100 * 1024 * 1024 },
];

function upload(label, bytes) {
  // Upload via the Bot API (as the bot) so a file_id is minted for OUR bot.
  const path = `/tmp/fixture-${label}.bin`;
  const buf = Buffer.alloc(bytes, 0);
  for (let i = 0; i < bytes; i += 65536) {
    // deterministic pseudo-random content in 64 KiB pages
    const page = i / 65536;
    for (let j = 0; j < Math.min(65536, bytes - i); j++) {
      buf[i + j] = (page * 31 + j * 7 + ((j * j) % 251)) & 0xff;
    }
  }
  writeFileSync(path, buf);
  const fd = spawnSync(
    'curl',
    [
      '-sS',
      '-X', 'POST',
      '-F', `chat_id=${chatId}`,
      '-F', `caption=fixture ${label}`,
      '-F', `document=@${path}`,
      `${API}/sendDocument`,
    ],
    { encoding: 'utf8', maxBuffer: 1024 * 1024 * 64 },
  );
  if (fd.status !== 0) throw new Error(`curl failed: ${fd.stderr}`);
  const json = JSON.parse(fd.stdout);
  if (!json.ok) throw new Error(`sendDocument failed: ${JSON.stringify(json.description)}`);
  return json.result.document.file_id;
}

console.log('Uploading fixture files (this may take a while)...');
const out = [];
for (const { label, bytes } of SIZES) {
  process.stdout.write(`  ${label}... `);
  try {
    const fileId = upload(label, bytes);
    console.log('ok');
    out.push(`TEST_FILE_ID_${label}="${fileId}"`);
  } catch (e) {
    console.log(`SKIPPED (${e.message})`);
  }
}

console.log('\nAppend these to .dev.vars:\n');
console.log(out.join('\n'));
if (existsSync('.dev.vars')) {
  console.log('\n(dev.vars currently exists; merge manually)');
} else {
  writeFileSync('.dev.vars', out.join('\n') + '\n');
  console.log('\n(wrote .dev.vars — add your TELEGRAM_* secrets too; never commit it)');
}
