/**
 * Byte helpers shared across the MTProto implementation.
 *
 * Workers has no Node `Buffer`; all binary data is `Uint8Array`. These helpers
 * are small, allocation-conscious, and bounds-checked.
 */

/** Concatenate a list of Uint8Arrays. */
export function concat(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** View `bytes` without copying. */
export function slice(bytes: Uint8Array, start: number, end?: number): Uint8Array {
  return bytes.subarray(start, end);
}

/** Constant-time-ish comparison for MAC/tag checks. */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** Hex-encode (diagnostics/tests only; never used for secrets). */
export function toHex(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

/** Interpret bytes (any length) as an unsigned big-endian integer. */
export function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (const b of bytes) {
    n = (n << 8n) | BigInt(b);
  }
  return n;
}

/** Interpret bytes (any length) as an unsigned little-endian integer. */
export function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    n = (n << 8n) | BigInt(bytes[i]!);
  }
  return n;
}

/** Serialize a non-negative BigInt to exactly `length` bytes, big-endian. */
export function bigIntToBytesBE(value: bigint, length: number): Uint8Array {
  if (value < 0n) throw new Error('bigIntToBytesBE: negative value');
  const out = new Uint8Array(length);
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  if (value !== 0n) throw new Error('bigIntToBytesBE: value overflows length');
  return out;
}

/** Compare two byte arrays. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/** `crypto.getRandomValues` bound to `length` bytes. */
export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

/** Uniform random BigInt in [0, limit). */
export function randomBigInt(limit: bigint): bigint {
  const byteLen = (limit.toString(2).length + 7) >> 3;
  // Rejection sampling keeps the distribution uniform.
  for (;;) {
    const candidate = bytesToBigIntBE(randomBytes(byteLen));
    if (candidate < limit) return candidate;
  }
}

/** Uniform random BigInt in [minInclusive, maxExclusive). */
export function randomBigIntRange(minInclusive: bigint, maxExclusive: bigint): bigint {
  return minInclusive + randomBigInt(maxExclusive - minInclusive);
}
