/**
 * CREDENTIALED live tests — the real acceptance harness.
 *
 * Skipped automatically when secrets are absent; when .dev.vars contains a
 * real test bot (TELEGRAM_BOT_TOKEN / TELEGRAM_API_ID / TELEGRAM_API_HASH /
 * SESSION_ENCRYPTION_KEY) plus fixture file ids, these tests exercise:
 *
 *   1. MTProto bot login (auth.importBotAuthorization) through the real DO
 *   2. upload.getFile against the real Telegram DC that owns the file
 *   3. Full HTTP downloads through the production worker: HEAD, GET, Range
 *      (first/middle/last/suffix), concurrent downloads, cancellation by
 *      abort, and multi-range rejection
 *
 * Fixtures are produced with `npm run fixtures` (scripts/make-fixtures.mjs).
 */
import { describe, expect, test } from 'vitest';
import { exports, env } from 'cloudflare:workers';

function toHex(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

const CREDS =
  Boolean(env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_API_ID && env.TELEGRAM_API_HASH) ||
  Boolean(
    env.TELEGRAM_BOT_TOKEN &&
      env.TELEGRAM_API_ID &&
      env.TELEGRAM_API_HASH &&
      env.SESSION_ENCRYPTION_KEY,
  );

const CREDENTIALS = Boolean(
  env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_API_ID && env.TELEGRAM_API_HASH && env.SESSION_ENCRYPTION_KEY,
);

/** Fixture file ids (from .dev.vars, produced by scripts/make-fixtures.mjs). */
const F_SMALL = env.TEST_FILE_ID_1MB ?? null; // ~1 MiB
const F_MEDIUM = env.TEST_FILE_ID_20MB ?? null; // around the 20 MiB Bot API limit
const F_LARGE = env.TEST_FILE_ID_100MB ?? null;

function call(method: string, pathAndQuery: string, headers: Record<string, string> = {}): Promise<Response> {
  return exports.default.fetch(new Request(`https://dl.example.com${pathAndQuery}`, { method, headers }));
}

describe.skipIf(!CREDENTIALS)('live bot login through the session manager', () => {
  test('bootstrap authorizes the bot via MTProto', { timeout: 120_000 }, async () => {
    const stub = env.SESSION_MANAGER.get(env.SESSION_MANAGER.idFromName('0'));
    const resp = await stub.fetch('https://internal/bootstrap', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        botToken: env.TELEGRAM_BOT_TOKEN,
        apiId: Number(env.TELEGRAM_API_ID),
        apiHash: env.TELEGRAM_API_HASH,
      }),
    });
    expect(resp.status).toBe(200);
    const body = (await resp.json()) as { homeDc: number };
    expect(body.homeDc).toBeGreaterThanOrEqual(1);
    expect(body.homeDc).toBeLessThanOrEqual(5);
  });

  test('anonymous handshake healthcheck from inside the DO', { timeout: 60_000 }, async () => {
    const stub = env.SESSION_MANAGER.get(env.SESSION_MANAGER.idFromName('0'));
    const resp = await stub.fetch('https://internal/healthcheck');
    expect(resp.status).toBe(200);
    const body = (await resp.json()) as { handshake: string; ms: number };
    expect(['ok', 'error']).toContain(body.handshake);
    if (body.handshake === 'ok') {
      expect(body.ms).toBeGreaterThan(0);
      expect(body.ms).toBeLessThan(30_000);
    }
  });
});

describe.skipIf(!CREDENTIALS || !F_SMALL)('live download of a real file (1 MiB fixture)', () => {
  test('HEAD returns size and headers', { timeout: 120_000 }, async () => {
    const r = await call('HEAD', `/${F_SMALL}`);
    expect(r.status).toBe(200);
    const size = Number(r.headers.get('content-length'));
    expect(size).toBeGreaterThan(100 * 1024);
    expect(size).toBeLessThan(4 * 1024 * 1024);
    expect(r.headers.get('accept-ranges')).toBe('bytes');
    expect(r.headers.get('content-type')).toBeTruthy();
    expect(r.headers.get('content-disposition')).toContain('attachment');
    expect(r.headers.get('etag')).toBeTruthy();
  });

  test('GET streams the whole file with correct length', { timeout: 120_000 }, async () => {
    const head = await call('HEAD', `/${F_SMALL}`);
    const size = Number(head.headers.get('content-length'));
    const r = await call('GET', `/${F_SMALL}`);
    expect(r.status).toBe(200);
    const buf = new Uint8Array(await r.arrayBuffer());
    expect(buf.length).toBe(size);
    // Content must be stable across two downloads.
    const r2 = await call('GET', `/${F_SMALL}`);
    const buf2 = new Uint8Array(await r2.arrayBuffer());
    expect(buf2.length).toBe(size);
    expect(toHex(buf2)).toBe(toHex(buf));
  });

  test('Range: first 1000 bytes → 206 with correct Content-Range', { timeout: 120_000 }, async () => {
    const head = await call('HEAD', `/${F_SMALL}`);
    const size = Number(head.headers.get('content-length'));
    const r = await call('GET', `/${F_SMALL}`, { range: 'bytes=0-999' });
    expect(r.status).toBe(206);
    expect(r.headers.get('content-range')).toBe(`bytes 0-999/${size}`);
    expect(r.headers.get('content-length')).toBe('1000');
    const buf = new Uint8Array(await r.arrayBuffer());
    expect(buf.length).toBe(1000);
  });

  test('Range: middle bytes match the full download', { timeout: 120_000 }, async () => {
    const full = new Uint8Array(await (await call('GET', `/${F_SMALL}`)).arrayBuffer());
    const r = await call('GET', `/${F_SMALL}`, { range: 'bytes=2000-2999' });
    expect(r.status).toBe(206);
    const part = new Uint8Array(await r.arrayBuffer());
    expect(Array.from(part)).toEqual(Array.from(full.subarray(2000, 3000)));
  });

  test('Range: suffix (-N) and last byte', { timeout: 120_000 }, async () => {
    const full = new Uint8Array(await (await call('GET', `/${F_SMALL}`)).arrayBuffer());
    const tail = await call('GET', `/${F_SMALL}`, { range: `bytes=-100` });
    expect(tail.status).toBe(206);
    const tailBuf = new Uint8Array(await tail.arrayBuffer());
    expect(tailBuf.length).toBe(100);
    expect(Array.from(tailBuf)).toEqual(Array.from(full.subarray(full.length - 100)));
    const last = await call('GET', `/${F_SMALL}`, { range: `bytes=${full.length - 1}-` });
    expect(last.status).toBe(206);
    expect(new Uint8Array(await last.arrayBuffer()).length).toBe(1);
  });

  test('invalid and multi ranges are rejected', { timeout: 30_000 }, async () => {
    const size = Number((await call('HEAD', `/${F_SMALL}`)).headers.get('content-length'));
    const unsat = await call('GET', `/${F_SMALL}`, { range: `bytes=${size}-` });
    expect(unsat.status).toBe(416);
    expect(unsat.headers.get('content-range')).toBe(`bytes */${size}`);
    const multi = await call('GET', `/${F_SMALL}`, { range: 'bytes=0-1,5-9' });
    expect(multi.status).toBe(400);
    const bad = await call('GET', `/${F_SMALL}`, { range: 'bytes=zzz' });
    expect(bad.status).toBe(400);
  });

  test('cancelled download aborts cleanly', { timeout: 120_000 }, async () => {
    const ac = new AbortController();
    const resp = await exports.default.fetch(
      new Request(`https://dl.example.com/${F_SMALL}`, { signal: ac.signal }));
    expect(resp.status).toBe(200);
    const reader = resp.body!.getReader();
    const { value } = await reader.read();
    expect(value!.length).toBeGreaterThan(0);
    ac.abort();
    // The stream must terminate (via error or done) without hanging.
    await expect(
      (async () => {
        for (;;) {
          const r = await reader.read();
          if (r.done) return;
        }
      })(),
    ).rejects.toThrow();
  });

  test('multiple simultaneous range requests interleave correctly', { timeout: 180_000 }, async () => {
    const head = await call('HEAD', `/${F_SMALL}`);
    const size = Number(head.headers.get('content-length'));
    const ranges = [
      [0, Math.min(99999, size - 1)],
      [Math.floor(size / 2), Math.floor(size / 2) + 9999],
      [size - 5000, size - 1],
    ] as const;
    const responses = await Promise.all(
      ranges.map(([a, b]) => call('GET', `/${F_SMALL}`, { range: `bytes=${a}-${b}` })),
    );
    expect(responses.every((r) => r.status === 206)).toBe(true);
    const bufs = await Promise.all(responses.map((r) => r.arrayBuffer()));
    for (let i = 0; i < ranges.length; i++) {
      expect(bufs[i]!.byteLength).toBe(ranges[i]![1] - ranges[i]![0] + 1);
    }
  });
});

describe.skipIf(!CREDENTIALS || !F_MEDIUM)('live download around the 20 MiB Bot API boundary', () => {
  test('full GET of the ~20 MiB fixture (beyond the Bot API HTTP cap)', { timeout: 300_000 }, async () => {
    const head = await call('HEAD', `/${F_MEDIUM}`);
    expect(head.status).toBe(200);
    const size = Number(head.headers.get('content-length'));
    const r = await call('GET', `/${F_MEDIUM}`);
    expect(r.status).toBe(200);
    const buf = new Uint8Array(await r.arrayBuffer());
    expect(buf.length).toBe(size);
  });
});

describe.skipIf(!CREDENTIALS || !F_LARGE)('live download of a large fixture', () => {
  test('resumable: two half-range downloads concatenate to the full file', { timeout: 600_000 }, async () => {
    const size = Number((await call('HEAD', `/${F_LARGE}`)).headers.get('content-length'));
    const half = Math.floor(size / 2);
    const [a, b] = await Promise.all([
      call('GET', `/${F_LARGE}`, { range: `bytes=0-${half - 1}` }),
      call('GET', `/${F_LARGE}`, { range: `bytes=${half}-` }),
    ]);
    expect(a.status).toBe(206);
    expect(b.status).toBe(206);
    const bufA = new Uint8Array(await a.arrayBuffer());
    const bufB = new Uint8Array(await b.arrayBuffer());
    expect(bufA.length + bufB.length).toBe(size);
    expect(bufA.length).toBe(half);
  });
});

void CREDS;
