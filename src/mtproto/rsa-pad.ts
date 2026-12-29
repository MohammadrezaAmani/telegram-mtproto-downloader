/**
 * The MTProto 2.0 RSA pad ("RSA_PAD"), per core.telegram.org/mtproto/auth_key §4.1
 * (verified byte-for-byte against td/mtproto/Handshake.cpp).
 *
 *   data (≤144 bytes) → padded to 192 with random bytes
 *   loop:
 *     temp_key       = random(32)
 *     data_with_hash = reverse_bytes(data_padded) + SHA256(temp_key + data_padded)
 *     ct             = AES256_IGE(data_with_hash, temp_key, iv=0)
 *     m              = (temp_key XOR SHA256(ct)) + ct        // 256 bytes
 *     if m < modulus: return raw_rsa_encrypt(m)
 */
import { createIge } from './aes-ige';
import { sha256 } from './sha';
import { bigIntToBytesBE, bytesToBigIntBE, concat, randomBytes, timingSafeEqual } from '../util/bytes';

export interface RsaPublicKey {
  /** 256-byte big-endian modulus. */
  n: Uint8Array;
  /** Public exponent (65537). */
  e: bigint;
  /** The 64-bit fingerprint the server announces in resPQ. */
  fingerprint: bigint;
}

/**
 * RSA-encrypt `data` (≤144 bytes) for `req_DH_params.encrypted_data`,
 * producing exactly 256 bytes.
 */
export async function rsaPad(data: Uint8Array, key: RsaPublicKey): Promise<Uint8Array> {
  if (data.length > 144) throw new Error('rsaPad: data too long');
  const dataPadded = new Uint8Array(192);
  dataPadded.set(data);
  crypto.getRandomValues(dataPadded.subarray(data.length)); // random padding

  const reversed = dataPadded.slice().reverse();
  const modulus = bytesToBigIntBE(key.n);

  for (let attempt = 0; attempt < 64; attempt++) {
    const tempKey = randomBytes(32);
    const hash = await sha256(concat([tempKey, dataPadded]));
    const dataWithHash = concat([reversed, hash]); // 224 bytes
    const ct = createIge(tempKey, new Uint8Array(32)).encrypt(dataWithHash);
    const ctHash = await sha256(ct);
    const m = new Uint8Array(256);
    for (let i = 0; i < 32; i++) m[i] = tempKey[i]! ^ ctHash[i]!;
    m.set(ct, 32);
    const mInt = bytesToBigIntBE(m);
    if (mInt < modulus) {
      const encrypted = modPowBigInt(mInt, key.e, modulus);
      return bigIntToBytesBE(encrypted, 256);
    }
    // m >= modulus: retry with a fresh temp_key (doc-mandated).
  }
  throw new Error('rsaPad: exhausted attempts');
}

function modPowBigInt(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

/**
 * Compute the Telegram server fingerprint of an RSA public key:
 * SHA1 over the TL serialization of the *bare* type `rsa_public_key` — i.e.
 * tlString(n) followed by tlString(e), with NO constructor id (the docs'
 * "bare type" wording; confirmed empirically against production fingerprints,
 * see tests/unit/rsa.test.ts) — then bytes [12..20) read as a little-endian
 * int64 (td/mtproto/RSA.cpp::get_fingerprint reads `as<int64>(sha1+12)`).
 */
export async function rsaFingerprint(key: { n: Uint8Array; e: bigint }): Promise<bigint> {
  const eBytes = bigIntToBytesBE(key.e, 3);
  const body = concat([tlString(key.n), tlString(eBytes)]);
  const digest = await tlSha1(body);
  let fp = 0n;
  for (let i = 19; i >= 12; i--) {
    fp = (fp << 8n) | BigInt(digest[i]!);
  }
  return BigInt.asIntN(64, fp);
}

/** TL string: 1-byte length (<254) or 0xFE + 3-byte length, padded to 4. */
function tlString(bytes: Uint8Array): Uint8Array {
  if (bytes.length < 254) {
    const total = 1 + bytes.length;
    const padded = total + ((4 - (total % 4)) % 4);
    const out = new Uint8Array(padded);
    out[0] = bytes.length;
    out.set(bytes, 1);
    crypto.getRandomValues(out.subarray(total));
    return out;
  }
  const total = 4 + bytes.length;
  const padded = total + ((4 - (total % 4)) % 4);
  const out = new Uint8Array(padded);
  out[0] = 0xfe;
  out[1] = bytes.length & 0xff;
  out[2] = (bytes.length >> 8) & 0xff;
  out[3] = (bytes.length >> 16) & 0xff;
  out.set(bytes, 4);
  crypto.getRandomValues(out.subarray(total));
  return out;
}

async function tlSha1(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-1', data);
  return new Uint8Array(digest);
}

/** Verify that `candidate` (a fingerprint from resPQ) matches one of `keys`. */
export function matchKeyByFingerprint(
  fingerprints: readonly bigint[],
  keys: readonly RsaPublicKey[],
): RsaPublicKey | null {
  for (const fp of fingerprints) {
    for (const key of keys) {
      if (timingSafeEqual(bigIntToBytesBE(BigInt.asUintN(64, key.fingerprint), 8), bigIntToBytesBE(BigInt.asUintN(64, fp), 8))) {
        return key;
      }
    }
  }
  return null;
}
