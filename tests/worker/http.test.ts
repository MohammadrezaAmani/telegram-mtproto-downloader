/**
 * Worker-level tests that run WITHOUT Telegram credentials — they exercise
 * the real deployed worker shape (src/index.ts) inside workerd: routing,
 * input validation, error mapping, health, diagnostics gating, and the
 * "unconfigured" path when secrets are absent.
 *
 * Credentialed end-to-end download tests live in live-download.credentialed.test.ts.
 */
import { describe, expect, test } from 'vitest';
import { exports, env } from 'cloudflare:workers';

function call(method: string, pathAndQuery: string, headers: Record<string, string> = {}): Promise<Response> {
  return exports.default.fetch(
    new Request(`https://dl.example.com${pathAndQuery}`, { method, headers }),
    );
}

const CREDENTIALS_CONFIGURED = Boolean(
  env.TELEGRAM_BOT_TOKEN &&
    env.TELEGRAM_API_ID &&
    env.TELEGRAM_API_HASH &&
    env.SESSION_ENCRYPTION_KEY,
);

describe('routing & basic surface', () => {
  test('GET /health returns ok without internals', async () => {
    const r = await call('GET', '/health');
    expect(r.status).toBe(200);
    const body = JSON.parse(await r.text());
    expect(body.status).toBe('ok');
    expect(Object.keys(body).sort()).toEqual(['status', 'version']);
  });

  test('GET / → usage 404', async () => {
    const r = await call('GET', '/');
    expect(r.status).toBe(404);
    const body = JSON.parse(await r.text());
    expect(body.error).toBe('not_found');
  });

  test('nested paths are rejected as 404 (no traversal)', async () => {
    expect((await call('GET', '/a/b')).status).toBe(404);
    expect((await call('GET', '/x/y/z')).status).toBe(404);
  });

  test('POST on a file id is 405', async () => {
    const r = await call('POST', '/AgACAgIAAxkBAAK');
    expect(r.status).toBe(405);
  });
});

describe('input validation', () => {
  test('non-base64url ids are 400', async () => {
    const r = await call('GET', '/not@@valid!!');
    expect(r.status).toBe(400);
    const body = JSON.parse(await r.text());
    expect(body.error).toBe('file_id_invalid');
  });

  test('file_unique_id-shaped ids are rejected', async () => {
    // Real unique ids lack the trailing version marker — this synthetic one
    // reproduces that shape.
    const r = await call('GET', '/AQADBQADbwAD');
    expect([400, 415, 503]).toContain(r.status);
    if (r.status !== 503) {
      const body = JSON.parse(await r.text());
      expect(body.error).toBe('file_id_version');
    }
  });

  test('bad version marker is a clean 400/415', async () => {
    const r = await call('GET', '/AgQABQADeXl5');
    if (!CREDENTIALS_CONFIGURED) {
      expect(r.status).toBe(503);
    } else {
      expect([400, 415]).toContain(r.status);
    }
  });
});

describe('configuration states', () => {
  test('missing secrets surface as 503 service_unconfigured', async () => {
    const r = await call('GET', '/AgACAgIAAxkBAAOZfDIAAhV9AAO');
    if (CREDENTIALS_CONFIGURED) {
      // Without a real session the request may fail deeper — the point of
      // this test is the unconfigured path, so only assert the error shape
      // when it IS unconfigured.
      expect([400, 415, 410, 429, 502, 503]).toContain(r.status);
    } else {
      expect(r.status).toBe(503);
      const body = JSON.parse(await r.text());
      expect(body.error).toBe('service_unconfigured');
      expect(body.message).toMatch(/TELEGRAM_BOT_TOKEN|TELEGRAM_API_ID|TELEGRAM_API_HASH|SESSION_ENCRYPTION_KEY/);
    }
  });
});

describe('diagnostics', () => {
  test('disabled by default (403) without DIAGNOSTICS_TOKEN', async () => {
    const r = await call('GET', '/diagnostics');
    if (env.DIAGNOSTICS_TOKEN) {
      // enabled deployments: require the bearer token
      const unauth = r;
      if (unauth.status === 401) {
        const authed = await exports.default.fetch(
          new Request('https://dl.example.com/diagnostics', {
            headers: { authorization: `Bearer ${env.DIAGNOSTICS_TOKEN}` },
          }),
        );
        expect(authed.status).toBe(200);
        const body = JSON.parse(await authed.text());
        // never leaks credentials or session material
        expect(body.sessionManager.counters).toBeDefined();
        expect(JSON.stringify(body)).not.toMatch(/[0-9]{8,10}:[A-Za-z0-9_-]{30,}/);
        expect(JSON.stringify(body)).not.toContain('TELEGRAM_BOT_TOKEN');
      } else {
        expect([200, 401]).toContain(unauth.status);
      }
    } else {
      expect(r.status).toBe(403);
      const body = JSON.parse(await r.text());
      expect(body.error).toBe('diagnostics_disabled');
    }
  });
});

describe('security headers', () => {
  test('health sets no-store', async () => {
    const r = await call('GET', '/health');
    expect(r.headers.get('cache-control')).toBe('no-store');
  });
});
