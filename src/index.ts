/**
 * Worker entry point — the public HTTP surface.
 *
 *   GET  /<FILE_ID>     stream the file (Range supported)
 *   HEAD /<FILE_ID>     metadata only
 *   POST /webhook       Telegram updates for the uploader bot (bot feature)
 *   GET  /health        liveness
 *   GET  /diagnostics   admin-gated counters (off by default)
 *
 * All Telegram traffic lives in the TelegramSessionManager Durable Object
 * (one per bot); the edge worker holds no sockets, sessions, or credentials
 * beyond what it forwards for the first bootstrap.
 */
import { getConfig, secretsPresent, type Env } from './env';
import { handleWebhook } from './bot/webhook';
import { streamDownload } from './http/download';
import { decodeFileId, FileIdError } from './fileid/decode';
import { errors } from './http/errors';
import { parseRangeHeader, RangeParseError, contentRangeHeader } from './http/range';
import {
  contentDispositionHeader,
  contentTypeFor,
  fallbackFilenameFor,
  sanitizeFilename,
} from './http/headers';
import { isLikelyFileId } from './util/base64url';

export { TelegramSessionManager } from './do/manager';
export { RateLimiter } from './do/limiter';

const VERSION = '1.0.0';

/** SHA-256(bot token) hex — derives the session manager's DO id name so the
 * token itself never becomes an object name and multiple bots coexist. */
async function botKey(env: Env): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(env.TELEGRAM_BOT_TOKEN));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sessionManagerStubId(env: Env, shard: number): Promise<DurableObjectId> {
  // One logical manager per bot per shard; the name is the SHA-256 of the
  // bot token (never the token itself), so multiple bots can coexist on one
  // account and the token never becomes an object name.
  const key = await botKey(env);
  return env.SESSION_MANAGER.idFromName(`${key}:${shard}`);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = decodeURIComponent(url.pathname).replace(/^\/+/, '');

    if (path === 'health') {
      return new Response(
        JSON.stringify({ status: 'ok', version: VERSION }),
        { status: 200, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } },
      );
    }

    if (path === 'diagnostics') {
      return handleDiagnostics(request, env);
    }

    if (path === 'webhook') {
      // Uploader bot (src/bot/): POST-only, authenticated by the Telegram
      // webhook secret header. `webhook` is a reserved path — real file ids
      // are base64url and never that string, and file downloads are GET/HEAD.
      if (request.method !== 'POST') {
        return errors.methodNotAllowed();
      }
      return handleWebhook(request, env);
    }

    if (path === '' || path === '/') {
      return errors.notFound();
    }

    if (path.includes('/')) {
      // single-segment file ids only — no traversal, no nesting
      return errors.notFound();
    }

    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return errors.methodNotAllowed();
    }

    // Validate the public input first — bad ids are rejected regardless of
    // whether the deployment's secrets are configured.
    if (!isLikelyFileId(path)) {
      return errors.badFileId();
    }

    const config = getConfig(env);
    const secretState = secretsPresent(env);
    if (!secretState.ok) {
      return errors.unavailable(secretState.missing);
    }

    return handleFile(request, env, config, path, url);
  },
};

async function handleDiagnostics(request: Request, env: Env): Promise<Response> {
  const config = getConfig(env);
  if (!config.diagnosticsEnabled) {
    return errors.diagnosticsDisabled();
  }
  const auth = request.headers.get('authorization') ?? '';
  const expected = `Bearer ${env.DIAGNOSTICS_TOKEN}`;
  if (auth.length !== expected.length) {
    return errors.diagnosticsUnauthorized();
  }
  // constant-time-ish compare
  let diff = 0;
  for (let i = 0; i < auth.length; i++) {
    diff |= auth.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  if (diff !== 0) return errors.diagnosticsUnauthorized();

  const stub = env.SESSION_MANAGER.get(await sessionManagerStubId(env, 0));
  const stats = await stub.fetch('https://internal/stats');
  const body = await stats.json();
  return new Response(
    JSON.stringify({ version: VERSION, sessionManager: body }, null, 2),
    { status: 200, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } },
  );
}

interface ProbeResult {
  size: number;
  mimeHint: string | null;
}

async function handleFile(
  request: Request,
  env: Env,
  config: ReturnType<typeof getConfig>,
  fileId: string,
  url: URL,
): Promise<Response> {
  if (!isLikelyFileId(fileId)) {
    return errors.badFileId();
  }

  let decoded;
  try {
    decoded = decodeFileId(fileId);
  } catch (e) {
    if (e instanceof FileIdError) {
      if (e.code === 'file_id_unique') return errors.badFileId('file_id_unique', e.message);
      return errors.badFileId(e.code, e.message);
    }
    return errors.badFileId();
  }

  if (decoded.location.kind === 'document' || decoded.location.kind === 'photo' || decoded.location.kind === 'photoLegacy' || decoded.location.kind === 'peerPhoto') {
    // ok — handled below
  } else {
    return errors.badFileId('file_id_unsupported', 'location type not downloadable');
  }

  const probe = await probeFileSize(env, fileId);
  if (probe instanceof Response) return probe;
  const { size, mimeHint } = probe;
  if (size > config.maxFileSizeBytes) {
    return errors.tooLarge();
  }

  // Range handling (single range only).
  const rangeHeader = request.headers.get('range');
  let range: { start: number; end: number } | null = null;
  let isPartial = false;
  if (rangeHeader) {
    try {
      range = parseRangeHeader(rangeHeader, size);
      isPartial = true;
    } catch (e) {
      if (e instanceof RangeParseError) {
        if (e.kind === 'unsatisfiable') return errors.rangeNotSatisfiable(size);
        if (e.kind === 'multi') return errors.multiRange();
        return errors.badFileId('range_invalid', e.message);
      }
      throw e;
    }
  }
  const start = range?.start ?? 0;
  const endInclusive = range ? range.end : size - 1;
  const length = endInclusive - start + 1;

  // HEAD counts as a request without charging the advertised file size.
  const rl = await checkRateLimit(env, request, request.method === 'HEAD' ? 0 : length);
  if (!rl.allowed) {
    return errors.rateLimited(rl.retryAfterSec);
  }

  const filename = sanitizeFilename(url.searchParams.get('filename'), fallbackFilenameFor(decoded.fileType));
  const contentType = contentTypeFor(decoded.fileType, mimeHint, filename);

  const baseHeaders: Record<string, string> = {
    'content-type': contentType,
    'content-length': String(length),
    'accept-ranges': 'bytes',
    'content-disposition': contentDispositionHeader(filename, true),
    etag: `"${decoded.uniqueKey}-${size}"`,
    'cache-control': config.defaultCacheControl,
    'x-content-type-options': 'nosniff',
  };
  if (isPartial) {
    baseHeaders['content-range'] = contentRangeHeader(start, endInclusive, size);
  }

  if (request.method === 'HEAD') {
    return new Response(null, { status: isPartial ? 206 : 200, headers: baseHeaders });
  }

  // Give each part its own Durable Object invocation and CPU budget.
  const partSize = 128 * 1024 * 1024;
  const stub = env.SESSION_MANAGER.get(await sessionManagerStubId(env, 0));
  const download = (offset: number, partLength: number) => stub.fetch('https://internal/download', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      fileId,
      offset: String(offset),
      length: String(partLength),
    }),
  });
  const firstLength = Math.min(length, partSize);
  const dl = await download(start, firstLength);

  if (!dl.ok) {
    const errBody = (await dl.json().catch(() => ({}))) as { error?: string; message?: string };
    switch (errBody.error) {
      case 'file_reference_expired':
        return errors.fileReferenceExpired();
      case 'flood_wait':
        return errors.floodWait(1);
      case 'cdn_redirect_unsupported':
        return errors.cdnUnsupported();
      case 'too_many_concurrent_downloads':
        return errors.rateLimited(2);
      case 'telegram_error':
        return errors.telegramError(errBody.message ?? 'unknown');
      case 'file_id_invalid':
      case 'file_id_unsupported':
      case 'file_id_unique':
      case 'file_id_version':
        return errors.badFileId(errBody.error, errBody.message ?? 'invalid file_id');
      default:
        return errors.sessionManager(errBody.message ?? 'session manager error');
    }
  }

  if (!dl.body) return errors.sessionManager('download returned no body');
  return new Response(streamDownload(dl.body, start, length, partSize, download), {
    status: isPartial ? 206 : 200,
    headers: baseHeaders,
  });
}

/**
 * File-size probing with the manager DO. Sizes are immutable per file and
 * cached permanently in DO storage, so repeat requests cost nothing.
 */
async function probeFileSize(env: Env, fileId: string): Promise<ProbeResult | Response> {
  const stub = env.SESSION_MANAGER.get(await sessionManagerStubId(env, 0));
  const resp = await stub.fetch('https://internal/probe', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ fileId }),
  });
  if (!resp.ok) {
    const errBody = (await resp.json().catch(() => ({}))) as { error?: string; message?: string };
    switch (errBody.error) {
      case 'file_reference_expired':
        return errors.fileReferenceExpired();
      case 'flood_wait':
        return errors.floodWait(1);
      case 'cdn_redirect_unsupported':
        return errors.cdnUnsupported();
      case 'file_id_invalid':
      case 'file_id_unsupported':
      case 'file_id_unique':
      case 'file_id_version':
        return errors.badFileId(errBody.error, errBody.message ?? 'invalid file_id');
      case 'telegram_error':
        return errors.telegramError(errBody.message ?? 'unknown');
      default:
        return errors.sessionManager(errBody.message ?? 'session manager error');
    }
  }
  return (await resp.json()) as ProbeResult;
}

async function checkRateLimit(
  env: Env,
  request: Request,
  costBytes: number,
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  const config = getConfig(env);
  if (config.rateLimitRpm === 0 && config.rateLimitBytesPerMin === 0) {
    return { allowed: true, retryAfterSec: 0 };
  }
  const ip =
    request.headers.get('cf-connecting-ip') ??
    request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ??
    'unknown';
  const stub = env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(ip));
  const resp = await stub.fetch('https://internal/check', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ip, costBytes }),
  });
  return (await resp.json()) as { allowed: boolean; retryAfterSec: number };
}
