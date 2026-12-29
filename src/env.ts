/**
 * Environment bindings (wrangler.jsonc) + runtime configuration with
 * validated tunables and sane defaults.
 */

export interface Env {
  // Secrets (wrangler secret put)
  TELEGRAM_BOT_TOKEN: string;
  TELEGRAM_API_ID: string; // numeric string
  TELEGRAM_API_HASH: string;
  SESSION_ENCRYPTION_KEY: string; // base64 of 32 random bytes
  // Uploader-bot webhook secret (setWebhook secret_token) — optional feature
  TELEGRAM_WEBHOOK_SECRET?: string;
  DIAGNOSTICS_TOKEN?: string;

  // Non-secret vars (wrangler.jsonc "vars")
  MAX_CONCURRENT_DOWNLOADS: string;
  MAX_FILE_SIZE_MB: string;
  RATE_LIMIT_RPM: string;
  RATE_LIMIT_BYTES_PER_MIN: string;
  DIAGNOSTICS_ENABLED: string;
  DEFAULT_CACHE_CONTROL: string;
  SESSION_DO_SHARDS: string;

  // Durable Object bindings
  SESSION_MANAGER: DurableObjectNamespace;
  RATE_LIMITER: DurableObjectNamespace;
}

export interface AppConfig {
  maxConcurrentDownloads: number;
  maxFileSizeMb: number;
  maxFileSizeBytes: number;
  rateLimitRpm: number;
  rateLimitBytesPerMin: number;
  diagnosticsEnabled: boolean;
  defaultCacheControl: string;
  sessionDoShards: number;
}

function num(value: string | undefined, fallback: number, min: number, max: number): number {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(n)));
}

export function getConfig(env: Env): AppConfig {
  const diagnosticsTokenPresent = Boolean(env.DIAGNOSTICS_TOKEN && env.DIAGNOSTICS_TOKEN.length > 0);
  return {
    maxConcurrentDownloads: num(env.MAX_CONCURRENT_DOWNLOADS, 8, 1, 64),
    maxFileSizeMb: num(env.MAX_FILE_SIZE_MB, 4000, 1, 4000),
    get maxFileSizeBytes() {
      return this.maxFileSizeMb * 1024 * 1024;
    },
    rateLimitRpm: num(env.RATE_LIMIT_RPM, 60, 0, 100000),
    rateLimitBytesPerMin: num(env.RATE_LIMIT_BYTES_PER_MIN, 256 * 1024 * 1024, 0, 16 * 1024 * 1024 * 1024),
    diagnosticsEnabled: env.DIAGNOSTICS_ENABLED === 'true' && diagnosticsTokenPresent,
    defaultCacheControl: env.DEFAULT_CACHE_CONTROL || 'private, max-age=0',
    sessionDoShards: num(env.SESSION_DO_SHARDS, 1, 1, 16),
  };
}

/** True when the mandatory secrets are present and well-formed. */
export function secretsPresent(env: Env): { ok: boolean; missing: string[] } {
  const missing: string[] = [];
  if (!env.TELEGRAM_BOT_TOKEN || !/^\d+:[A-Za-z0-9_-]{30,60}$/.test(env.TELEGRAM_BOT_TOKEN)) {
    missing.push('TELEGRAM_BOT_TOKEN');
  }
  if (!env.TELEGRAM_API_ID || !/^\d+$/.test(env.TELEGRAM_API_ID)) {
    missing.push('TELEGRAM_API_ID');
  }
  if (!env.TELEGRAM_API_HASH || !/^[a-f0-9]{32}$/i.test(env.TELEGRAM_API_HASH)) {
    missing.push('TELEGRAM_API_HASH');
  }
  let keyOk = false;
  try {
    const raw = atob(env.SESSION_ENCRYPTION_KEY ?? '');
    keyOk = raw.length === 32;
  } catch {
    keyOk = false;
  }
  if (!keyOk) missing.push('SESSION_ENCRYPTION_KEY');
  return { ok: missing.length === 0, missing };
}
