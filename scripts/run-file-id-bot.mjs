import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { buildReplyText, parseUpdate } from '../src/bot/reply.ts';

const token = process.env.TELEGRAM_BOT_TOKEN ?? (
  process.env.CREDENTIALS_DIRECTORY
    ? readFileSync(join(process.env.CREDENTIALS_DIRECTORY, 'bot-token'), 'utf8').trim()
    : ''
);
if (!/^\d+:[A-Za-z0-9_-]{30,60}$/.test(token)) {
  console.error('A valid Telegram bot token is required.');
  process.exit(1);
}

const downloadOrigin = URL.parse(process.env.TELEGRAM_DOWNLOAD_ORIGIN ?? '');
if (downloadOrigin?.protocol !== 'https:' || downloadOrigin.href !== `${downloadOrigin.origin}/`) {
  console.error('TELEGRAM_DOWNLOAD_ORIGIN must be the HTTPS origin of the download Worker.');
  process.exit(1);
}

const shutdown = new globalThis.AbortController();
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => shutdown.abort());
}

class BotApiError extends Error {
  constructor(method, code, retryAfter = 0) {
    super(`${method} failed (Telegram status ${code}).`);
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

async function telegram(method, body, timeoutMs = 10_000) {
  const { AbortSignal } = globalThis;
  const response = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.any([shutdown.signal, AbortSignal.timeout(timeoutMs)]),
  });
  const payload = await response.json();
  if (!response.ok || !payload.ok) {
    throw new BotApiError(method, payload.error_code ?? response.status, payload.parameters?.retry_after);
  }
  return payload.result;
}

async function main() {
  const bot = await telegram('getMe', {});
  console.info(`Polling updates for @${bot.username}.`);

  const commandTarget = bot.username.toLowerCase();
  let offset = 0;
  let backoff = 1_000;
  let pollingConfirmed = false;

  while (!shutdown.signal.aborted) {
    try {
      const updates = await telegram('getUpdates', {
        offset,
        timeout: pollingConfirmed ? 30 : 0,
        allowed_updates: ['message'],
      }, 40_000);
      if (!pollingConfirmed) {
        console.info('Telegram accepted update polling.');
        pollingConfirmed = true;
      }

      for (const update of updates) {
        const parsed = parseUpdate(update);
        if (parsed) {
          const command = parsed.text?.match(/^\/(start|help)(?:@([A-Za-z0-9_]+))?(?:\s|$)/i);
          const helpRequested = command && (!command[2] || command[2].toLowerCase() === commandTarget);
          const privateText = parsed.text && update.message.chat.type === 'private';
          if (parsed.file || helpRequested || privateText) {
            const reply = buildReplyText(downloadOrigin.origin, parsed);
            try {
              await telegram('sendMessage', { chat_id: parsed.chatId, text: reply, disable_web_page_preview: true });
              console.info(parsed.file ? 'Replied with a download link.' : 'Replied with usage instructions.');
            } catch (error) {
              if (!(error instanceof BotApiError) || ![400, 403].includes(error.code)) throw error;
              console.warn(error.message);
            }
          }
        }
        offset = update.update_id + 1;
      }

      backoff = 1_000;
    } catch (error) {
      if (shutdown.signal.aborted) break;
      if (error instanceof BotApiError && [401, 409].includes(error.code)) throw error;
      console.warn(error instanceof BotApiError ? error.message : 'Telegram connection failed.');
      const retryAfter = error instanceof BotApiError ? error.retryAfter * 1_000 : 0;
      await sleep(Math.max(retryAfter, backoff), undefined, { signal: shutdown.signal }).catch(() => undefined);
      backoff = Math.min(backoff * 2, 30_000);
    }
  }
}

try {
  await main();
} catch (error) {
  if (!shutdown.signal.aborted) {
    console.error(error instanceof BotApiError ? error.message : 'Could not start the Telegram bot.');
    process.exitCode = 1;
  }
}
