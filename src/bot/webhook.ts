/**
 * Telegram Bot API webhook — the uploader-bot half of the service.
 *
 * Telegram POSTs message updates here (registered via `npm run set-webhook`);
 * each update that carries a file is answered with a download link on this
 * same deployment (`<origin>/<file_id>`), delivered with `sendMessage`.
 *
 * Security posture:
 *  - Every update is authenticated by the `X-Telegram-Bot-Api-Secret-Token`
 *    header, compared in constant time (sha-256 then timing-safe equal).
 *  - The bot token appears only in the outbound sendMessage URL; it is never
 *    logged, echoed, or included in any response.
 *  - Replies contain only file_ids and the public origin — no credentials.
 *  - Update kinds we do not act on are acknowledged with 200 so Telegram
 *    stops redelivering them.
 */
import type { Env } from '../env';
import { errors, problemJson } from '../http/errors';
import { timingSafeEqual } from '../util/bytes';
import { sha256 } from '../mtproto/sha';
import { parseUpdate, buildReplyText } from './reply';

/** Header Telegram echoes back on every webhook call (setWebhook secret_token). */
const SECRET_HEADER = 'x-telegram-bot-api-secret-token';

/** Bot API update bodies are small; anything bigger is not a Telegram update. */
const MAX_BODY_BYTES = 512 * 1024;

const REPLY_TIMEOUT_MS = 10_000;

/** Delivers a reply; resolves false on any failure (caller returns 5xx so
 * Telegram redelivers the update and we retry the reply). */
export type BotReplySender = (chatId: number, text: string) => Promise<boolean>;

/** Default sender: Bot API sendMessage. Plain text — no parse_mode, previews
 * disabled so Telegram's link previewer never fetches our download URLs. */
async function sendTelegramMessage(env: Env, chatId: number, text: string): Promise<boolean> {
  const res = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, text, disable_web_page_preview: true }),
    signal: AbortSignal.timeout(REPLY_TIMEOUT_MS),
  });
  await res.arrayBuffer().catch(() => {}); // drain for connection reuse
  return res.ok;
}

async function secretsMatch(received: string, expected: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [a, b] = await Promise.all([sha256(enc.encode(received)), sha256(enc.encode(expected))]);
  return timingSafeEqual(a, b);
}

function acknowledged(): Response {
  return new Response('{"ok":true}', {
    status: 200,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });
}

/**
 * Handle one webhook delivery. `sender` is injectable for tests; production
 * callers omit it and get the real Bot API sender.
 */
export async function handleWebhook(
  request: Request,
  env: Env,
  sender?: BotReplySender,
): Promise<Response> {
  const secret = env.TELEGRAM_WEBHOOK_SECRET;
  if (!secret) {
    return errors.unavailable(['TELEGRAM_WEBHOOK_SECRET']);
  }
  if (!(await secretsMatch(request.headers.get(SECRET_HEADER) ?? '', secret))) {
    return problemJson(401, 'webhook_unauthorized', 'missing or invalid Telegram webhook secret');
  }

  const declaredLength = Number(request.headers.get('content-length') ?? '0');
  if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_BYTES) {
    return problemJson(413, 'webhook_body_too_large', 'update body exceeds the accepted size');
  }
  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) {
    return problemJson(413, 'webhook_body_too_large', 'update body exceeds the accepted size');
  }

  let update: unknown;
  try {
    update = JSON.parse(raw);
  } catch {
    return problemJson(400, 'webhook_bad_json', 'update body is not valid JSON');
  }

  const parsed = parseUpdate(update);
  if (parsed === null) {
    // Nothing to act on (edited message, callback query, …) — acknowledge.
    return acknowledged();
  }

  // The webhook host IS the download host, so links built from the request
  // origin are links into this deployment.
  const origin = new URL(request.url).origin;
  const text = buildReplyText(origin, parsed);

  const send = sender ?? ((chatId: number, t: string) => sendTelegramMessage(env, chatId, t));
  let delivered = false;
  try {
    delivered = await send(parsed.chatId, text);
  } catch {
    delivered = false;
  }
  if (!delivered) {
    // 5xx makes Telegram redeliver this update, which retries the reply. A
    // rare duplicate reply is possible; update-id dedup is not implemented.
    return problemJson(502, 'bot_reply_failed', 'could not deliver the reply to Telegram');
  }
  return acknowledged();
}
