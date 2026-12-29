/**
 * RateLimiter — per-IP token bucket in a Durable Object.
 * Two buckets: request count per minute and streamed bytes per minute.
 */
import type { Env } from '../env';

interface BucketState {
  tokens: number; // request tokens remaining
  byteTokens: number; // streaming-byte tokens remaining
  lastRefillSec: number;
}

export class RateLimiter {
  constructor(private state: DurableObjectState, private env: Env) {}

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname !== '/check') {
      return new Response('not found', { status: 404 });
    }
    const body = (await request.json()) as { ip?: string; costBytes?: number };
    if (!body.ip || body.ip.length > 64) {
      return new Response(JSON.stringify({ allowed: false, reason: 'invalid ip' }), {
        status: 400,
        headers: { 'content-type': 'application/json' },
      });
    }

    const rpm = Math.max(0, Number(this.env.RATE_LIMIT_RPM || '60'));
    const bytesPerMin = Math.max(0, Number(this.env.RATE_LIMIT_BYTES_PER_MIN || String(256 * 1024 * 1024)));
    const cost = Math.max(1, body.costBytes ?? 1);

    const key = `rl:${body.ip}`;
    const nowSec = Math.floor(Date.now() / 1000);
    const stored = await this.state.storage.get<BucketState>(key);
    const state: BucketState = stored ?? { tokens: rpm, byteTokens: bytesPerMin, lastRefillSec: nowSec };

    const elapsed = Math.max(0, nowSec - state.lastRefillSec);
    if (elapsed > 0) {
      state.tokens = Math.min(rpm, state.tokens + (elapsed / 60) * rpm);
      state.byteTokens = Math.min(bytesPerMin, state.byteTokens + (elapsed / 60) * bytesPerMin);
      state.lastRefillSec = nowSec;
    }

    const bytesRequested = Math.min(cost, bytesPerMin === 0 ? cost : bytesPerMin);
    const allowedRequests = rpm === 0 || state.tokens >= 1;
    const allowedBytes = bytesPerMin === 0 || state.byteTokens >= Math.min(bytesRequested, 1);

    let retryAfterSec = 1;
    if (!allowedRequests) {
      retryAfterSec = Math.max(1, Math.ceil((1 - state.tokens) / (rpm / 60)));
    } else if (!allowedBytes) {
      retryAfterSec = Math.max(
        1,
        Math.ceil((Math.min(bytesRequested, 1) - state.byteTokens) / (bytesPerMin / 60)),
      );
    } else {
      state.tokens -= 1;
      state.byteTokens -= bytesRequested;
    }

    await this.state.storage.put(key, state);
    return new Response(
      JSON.stringify({ allowed: allowedRequests && allowedBytes, retryAfterSec }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  }
}
