/**
 * Worker-runtime tests for the uploader-bot webhook (src/bot/webhook.ts).
 *
 * The happy paths use an injected reply sender, so no Bot API credentials or
 * outbound network calls are involved; the sender contract and payload text
 * are covered by tests/unit/bot.test.ts. Live end-to-end behavior (real
 * Telegram → webhook → sendMessage → reply in the chat) is exercised by
 * `npm run set-webhook` against a deployed instance.
 */
import { describe, expect, test } from 'vitest';
import { exports, env } from 'cloudflare:workers';
import { handleWebhook, type BotReplySender } from '../../src/bot/webhook';
import type { Env } from '../../src/env';

const SECRET = 'unit-test-webhook-secret-0001';

/** Minimal env for direct handleWebhook calls (sender is injected). */
const botEnv = {
  TELEGRAM_BOT_TOKEN: '1234567890:TEST-TOKEN-never-sent',
  TELEGRAM_WEBHOOK_SECRET: SECRET,
} as unknown as Env;

function webhookRequest(body: string, headers: Record<string, string> = {}): Request {
  return new Request('https://dl.example.com/webhook', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body,
  });
}

function documentUpdateJson(): string {
  return JSON.stringify({
    update_id: 100,
    message: {
      message_id: 1,
      chat: { id: 42, type: 'private' },
      document: {
        file_id: 'BQACAgIAAx0AAgAD-random-file-id-xyz123',
        file_unique_id: 'AgADrandom',
        file_name: 'report.pdf',
        file_size: 2516582,
      },
    },
  });
}

describe('webhook authentication & input handling', () => {
  test('wrong or missing secret header is 401', async () => {
    expect((await handleWebhook(webhookRequest(documentUpdateJson()), botEnv)).status).toBe(401);
    expect(
      (
        await handleWebhook(webhookRequest(documentUpdateJson(), {
          'x-telegram-bot-api-secret-token': 'wrong-secret',
        }), botEnv)
      ).status,
    ).toBe(401);
  });

  test('unconfigured webhook secret is a clean 503', async () => {
    const r = await handleWebhook(webhookRequest(documentUpdateJson()), {} as unknown as Env);
    expect(r.status).toBe(503);
    const body = JSON.parse(await r.text());
    expect(body.error).toBe('service_unconfigured');
    expect(body.message).toContain('TELEGRAM_WEBHOOK_SECRET');
  });

  test('malformed JSON is 400', async () => {
    const r = await handleWebhook(
      webhookRequest('not json at all', { 'x-telegram-bot-api-secret-token': SECRET }),
      botEnv,
    );
    expect(r.status).toBe(400);
    expect((JSON.parse(await r.text()) as { error: string }).error).toBe('webhook_bad_json');
  });

  test('oversized bodies are rejected 413 without parsing', async () => {
    const huge = 'x'.repeat(600 * 1024);
    const r = await handleWebhook(
      webhookRequest(huge, { 'x-telegram-bot-api-secret-token': SECRET }),
      botEnv,
    );
    expect(r.status).toBe(413);
    expect((JSON.parse(await r.text()) as { error: string }).error).toBe('webhook_body_too_large');
  });
});

describe('webhook reply flow (injected sender)', () => {
  function captureSender(calls: Array<{ chatId: number; text: string }>): BotReplySender {
    return async (chatId, text) => {
      calls.push({ chatId, text });
      return true;
    };
  }

  test('document update → 200 and a reply with the right chat, link and filename', async () => {
    const calls: Array<{ chatId: number; text: string }> = [];
    const r = await handleWebhook(
      webhookRequest(documentUpdateJson(), { 'x-telegram-bot-api-secret-token': SECRET }),
      botEnv,
      captureSender(calls),
    );
    expect(r.status).toBe(200);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.chatId).toBe(42);
    expect(calls[0]!.text).toContain('https://dl.example.com/BQACAgIAAx0AAgAD-random-file-id-xyz123?filename=report.pdf');
    expect(calls[0]!.text).toContain('report.pdf (2.4 MB)');
  });

  test('/start gets the help text', async () => {
    const calls: Array<{ chatId: number; text: string }> = [];
    const r = await handleWebhook(
      webhookRequest(JSON.stringify({ update_id: 1, message: { message_id: 2, chat: { id: 9 }, text: '/start' } }), {
        'x-telegram-bot-api-secret-token': SECRET,
      }),
      botEnv,
      captureSender(calls),
    );
    expect(r.status).toBe(200);
    expect(calls[0]!.text).toBe('عکس، ویدیو، ویس یا فایل بفرست تا لینک مستقیم دانلود بگیری.');
    expect(calls[0]!.chatId).toBe(9);
  });

  test('updates we do not act on are acknowledged without a reply', async () => {
    const calls: Array<{ chatId: number; text: string }> = [];
    const r = await handleWebhook(
      webhookRequest(JSON.stringify({ update_id: 1, edited_message: { message_id: 1, chat: { id: 1 }, text: 'x' } }), {
        'x-telegram-bot-api-secret-token': SECRET,
      }),
      botEnv,
      captureSender(calls),
    );
    expect(r.status).toBe(200);
    expect(calls).toHaveLength(0);
  });

  test('failed delivery is 502 so Telegram redelivers', async () => {
    const r = await handleWebhook(
      webhookRequest(documentUpdateJson(), { 'x-telegram-bot-api-secret-token': SECRET }),
      botEnv,
      async () => false,
    );
    expect(r.status).toBe(502);
    expect((JSON.parse(await r.text()) as { error: string }).error).toBe('bot_reply_failed');
  });

  test('a throwing sender is treated as a failed delivery', async () => {
    const r = await handleWebhook(
      webhookRequest(documentUpdateJson(), { 'x-telegram-bot-api-secret-token': SECRET }),
      botEnv,
      async () => {
        throw new Error('network went away');
      },
    );
    expect(r.status).toBe(502);
  });

  test('replies never contain the bot token', async () => {
    const calls: Array<{ chatId: number; text: string }> = [];
    await handleWebhook(
      webhookRequest(documentUpdateJson(), { 'x-telegram-bot-api-secret-token': SECRET }),
      botEnv,
      captureSender(calls),
    );
    expect(calls[0]!.text).not.toContain('TEST-TOKEN');
  });
});

describe('webhook routing in the deployed worker shape', () => {
  test('GET /webhook is 405 (reserved path, POST-only)', async () => {
    const r = await exports.default.fetch(new Request('https://dl.example.com/webhook'));
    expect(r.status).toBe(405);
  });

  test('POST /webhook without the secret bound is a clean 503 (or 401 when bound)', async () => {
    const r = await exports.default.fetch(
      new Request('https://dl.example.com/webhook', { method: 'POST', body: '{}' }),
    );
    // This sandbox/CI has no .dev.vars, so the secret is unconfigured → 503.
    // On a machine with a configured secret and no header it is 401.
    if (!env.TELEGRAM_WEBHOOK_SECRET) {
      expect(r.status).toBe(503);
    } else {
      expect(r.status).toBe(401);
    }
  });
});
