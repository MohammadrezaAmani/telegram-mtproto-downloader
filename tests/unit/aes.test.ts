/**
 * AES-256 + IGE correctness tests.
 *
 * Oracles:
 *   1. FIPS-197 Appendix C.3 (NIST official AES-256 vectors).
 *   2. Node's OpenSSL `aes-256-ecb` (independent implementation of the block
 *      cipher, exercised through the test runner's dev machine — note: tests
 *      run inside workerd where Node is unavailable, so pre-generated random
 *      vectors are committed as fixtures).
 *   3. `@cryptography/aes` (the IGE implementation used by GramJS in
 *      production) as an independent IGE oracle — dev dependency only.
 */
import { describe, expect, test } from 'vitest';
import { decryptBlock, encryptBlock, expandKey256 } from '../../src/mtproto/aes';
import { createIge } from '../../src/mtproto/aes-ige';

// FIPS-197 Appendix C.3:
// key = 000102...1f, plaintext = 00112233445566778899aabbccddeeff,
// ciphertext = 8ea2b7ca516745bfeafc49904b496089
const NIST_KEY = new Uint8Array(32).map((_, i) => i);
const NIST_PT = new Uint8Array([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
const NIST_CT = new Uint8Array([0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89]);

function hex(b: Uint8Array): string {
  let s = '';
  for (const v of b) s += v.toString(16).padStart(2, '0');
  return s;
}

describe('AES-256 block cipher', () => {
  test('FIPS-197 C.3 encrypt', () => {
    const ks = expandKey256(NIST_KEY);
    const block = NIST_PT.slice();
    encryptBlock(block, ks);
    expect(hex(block)).toBe(hex(NIST_CT));
  });

  test('FIPS-197 C.3 decrypt', () => {
    const ks = expandKey256(NIST_KEY);
    const block = NIST_CT.slice();
    decryptBlock(block, ks);
    expect(hex(block)).toBe(hex(NIST_PT));
  });

  test('random blocks round-trip', () => {
    for (let i = 0; i < 32; i++) {
      const key = crypto.getRandomValues(new Uint8Array(32));
      const plain = crypto.getRandomValues(new Uint8Array(16));
      const ks = expandKey256(key);
      const enc = plain.slice();
      encryptBlock(enc, ks);
      const dec = enc.slice();
      decryptBlock(dec, ks);
      expect(hex(dec)).toBe(hex(plain));
    }
  });

  test('committed OpenSSL ECB oracle vectors', async () => {
    // Generated with Node crypto (aes-256-ecb) — see tests/fixtures/README.md
    const { ECB_ORACLE_VECTORS } = await import('./fixtures/aes-ecb-oracle');
    for (const v of ECB_ORACLE_VECTORS) {
      const key = new Uint8Array((v.key.match(/../g) ?? []).map((b) => parseInt(b, 16)));
      const ks = expandKey256(key);
      const bytes = new Uint8Array((v.blocks[0].match(/../g) ?? []).map((b) => parseInt(b, 16)));
      const block = bytes.subarray(0, 16).slice();
      encryptBlock(block, ks);
      expect(hex(block)).toBe(v.blocks[1]);
    }
  });
});

describe('AES-256-IGE', () => {
  test('encrypt/decrypt round-trip across sizes', () => {
    const key = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(32));
    const ige = createIge(key, iv);
    for (const len of [16, 32, 64, 1024, 1024 * 64]) {
      const data = crypto.getRandomValues(new Uint8Array(len));
      const ct = ige.encrypt(data);
      expect(ct.length).toBe(len);
      expect(hex(ige.decrypt(ct))).toBe(hex(data));
    }
  });

  test('independent oracle (@cryptography/aes) encrypt+decrypt', async () => {
    const { IGE } = await import('@cryptography/aes');
    // @cryptography/aes works on Uint32Array words packed big-endian (see its
    // getWords: key[i]<<24 | key[i+1]<<16 | ...).
    const toWords = (b: Uint8Array): Uint32Array => {
      const out = new Uint32Array(b.length / 4);
      const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
      for (let i = 0; i < out.length; i++) out[i] = dv.getUint32(i * 4, false);
      return out;
    };
    const toBytes = (w: Uint32Array): Uint8Array => {
      const out = new Uint8Array(w.length * 4);
      const dv = new DataView(out.buffer);
      for (let i = 0; i < w.length; i++) dv.setUint32(i * 4, w[i]!, false);
      return out;
    };
    for (let i = 0; i < 16; i++) {
      const key = crypto.getRandomValues(new Uint8Array(32));
      const iv = crypto.getRandomValues(new Uint8Array(32));
      const data = crypto.getRandomValues(new Uint8Array(16 * (1 + (i % 7))));
      const oracle = new IGE(toWords(key), toWords(iv));
      const oracleCt = toBytes(oracle.encrypt(toWords(data)) as Uint32Array);
      const oraclePt = toBytes(oracle.decrypt(toWords(oracleCt)) as Uint32Array);
      expect(hex(oraclePt)).toBe(hex(data)); // sanity: oracle round-trips
      const ours = createIge(key, iv);
      expect(hex(ours.encrypt(data))).toBe(hex(oracleCt));
      expect(hex(ours.decrypt(oracleCt))).toBe(hex(data));
    }
  });

  test('invalid length rejected', () => {
    const ige = createIge(new Uint8Array(32), new Uint8Array(32));
    expect(() => ige.encrypt(new Uint8Array(15))).toThrow();
  });
});
