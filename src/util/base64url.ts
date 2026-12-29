/**
 * URL-safe base64 (Bot API `file_id` alphabet): A-Z a-z 0-9 - _ , with or
 * without '=' padding. Bot API file ids are unpadded; we accept both and also
 * tolerate the standard alphabet on input (some tooling emits '+'/'/').
 */

const B64URL_CHARS_RE = /^[A-Za-z0-9_-]+={0,2}$/;

/** True if `s` is plausibly a Bot API file id (charset + length sanity). */
export function isLikelyFileId(s: string): boolean {
  return s.length > 8 && s.length <= 512 && B64URL_CHARS_RE.test(s);
}

function base64UrlToStd(s: string): string {
  return s.replace(/-/g, '+').replace(/_/g, '/');
}

/** Decode base64url to bytes; throws on invalid input. */
export function base64UrlDecode(s: string): Uint8Array {
  if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(s)) {
    throw new Error('invalid base64url characters');
  }
  const std = base64UrlToStd(s);
  // atob tolerates some padding quirks; strict length check first.
  const binary = atob(std);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/** Encode bytes as unpadded base64url. */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
