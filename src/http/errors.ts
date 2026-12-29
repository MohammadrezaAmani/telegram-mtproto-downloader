/**
 * Consistent HTTP error responses (RFC 7807-style Problem JSON with stable
 * `code` values). No credentials, session data, or Telegram internals are
 * ever included.
 */
export interface ApiErrorBody {
  error: string;
  message: string;
}

export function problemJson(status: number, code: string, message: string, extraHeaders?: Record<string, string>): Response {
  const body: ApiErrorBody = { error: code, message };
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...(extraHeaders ?? {}),
    },
  });
}

export const errors = {
  badFileId(code = 'file_id_invalid', message = 'invalid file_id'): Response {
    return problemJson(400, code, message);
  },
  tooLarge(): Response {
    return problemJson(413, 'file_too_large', 'file exceeds the configured MAX_FILE_SIZE_MB limit');
  },
  rangeNotSatisfiable(size: number): Response {
    return problemJson(416, 'range_not_satisfiable', 'requested range is outside the file', {
      'content-range': `bytes */${size}`,
    });
  },
  multiRange(): Response {
    return problemJson(400, 'multi_range_unsupported', 'only a single byte range is supported');
  },
  fileReferenceExpired(): Response {
    return problemJson(
      410,
      'file_reference_expired',
      'the file_reference inside this file_id has expired; obtain a fresh file_id from the Bot API',
    );
  },
  floodWait(seconds: number): Response {
    return problemJson(429, 'flood_wait', 'Telegram rate limit reached; retry later', {
      'retry-after': String(seconds),
    });
  },
  cdnUnsupported(): Response {
    return problemJson(
      502,
      'cdn_redirect_unsupported',
      'Telegram redirected this file to a CDN download, which this service does not support',
    );
  },
  telegramError(message: string): Response {
    return problemJson(502, 'telegram_error', `upstream Telegram error: ${message}`);
  },
  sessionManager(message: string): Response {
    return problemJson(502, 'session_manager_error', message);
  },
  notFound(): Response {
    return problemJson(404, 'not_found', 'not found; usage: GET /<FILE_ID>');
  },
  unavailable(missing: string[]): Response {
    return problemJson(
      503,
      'service_unconfigured',
      `missing required secrets: ${missing.join(', ')} (see README "Secret configuration")`,
    );
  },
  diagnosticsDisabled(): Response {
    return problemJson(403, 'diagnostics_disabled', '/diagnostics is disabled in this deployment');
  },
  diagnosticsUnauthorized(): Response {
    return problemJson(401, 'diagnostics_unauthorized', 'missing or invalid diagnostics token');
  },
  methodNotAllowed(): Response {
    return problemJson(405, 'method_not_allowed', 'only GET and HEAD are supported on file ids');
  },
  rateLimited(retryAfterSec: number): Response {
    return problemJson(429, 'rate_limited', 'too many requests; retry later', {
      'retry-after': String(retryAfterSec),
    });
  },
};
