/**
 * SHA-1 / SHA-256 via WebCrypto (native in Workers). All call sites are async;
 * MTProto's use of SHA is modest (per-message key derivation).
 */

export async function sha1(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-1', data);
  return new Uint8Array(digest);
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', data);
  return new Uint8Array(digest);
}

/** HMAC-SHA256 (used to derive the DO storage encryption key check). */
export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, data);
  return new Uint8Array(sig);
}

/** Lower 64 bits of SHA1, little-endian view: MTProto's auth_key_id. */
export async function authKeyId(authKey: Uint8Array): Promise<bigint> {
  const h = await sha1(authKey);
  let n = 0n;
  for (let i = 12; i < 20; i++) {
    n = (n << 8n) | BigInt(h[i]!);
  }
  return n; // big-endian interpretation of bytes [12..20) == "lower-order bits"
}
