/** Unit tests for byte utils, base64url, abridged framing, gzip, TL codec. */
import { describe, expect, test } from 'vitest';
import { AbridgedFramer } from '../../src/mtproto/transport';
import { base64UrlDecode, base64UrlEncode, isLikelyFileId } from '../../src/util/base64url';
import { TlWriter, TlReader, TlError } from '../../src/mtproto/tl';
import { gunzip } from '../../src/mtproto/gzip';
import { bytesToBigIntBE, bytesToBigIntLE, bigIntToBytesBE, concat, timingSafeEqual, toHex } from '../../src/util/bytes';
import { modPow, isProbablyPrime } from '../../src/mtproto/bigint';
import { factorizePQ } from '../../src/mtproto/factor-rho';
import { C } from '../../src/mtproto/schema';
import { kdf2 } from '../../src/mtproto/connection';
import { createIge } from '../../src/mtproto/aes-ige';
import { decodeResPQ } from '../../src/mtproto/schema';

describe('bytes / base64url', () => {
  test('base64url round-trip without padding', () => {
    for (const len of [0, 1, 2, 3, 16, 255]) {
      const data = crypto.getRandomValues(new Uint8Array(len));
      const enc = base64UrlEncode(data);
      expect(enc).not.toMatch(/[+/=]/);
      expect(Array.from(base64UrlDecode(enc))).toEqual(Array.from(data));
    }
  });

  test('isLikelyFileId', () => {
    expect(isLikelyFileId('AgACAgIAAxUAAWRz')).toBe(true);
    expect(isLikelyFileId('short')).toBe(false);
    expect(isLikelyFileId('has space in it')).toBe(false);
    expect(isLikelyFileId('x'.repeat(600))).toBe(false);
  });

  test('bigint conversions', () => {
    expect(bytesToBigIntBE(new Uint8Array([1, 0, 0, 0]))).toBe(0x1000000n);
    expect(bytesToBigIntLE(new Uint8Array([1, 0, 0, 0]))).toBe(1n);
    expect(Array.from(bigIntToBytesBE(0x1000000n, 4))).toEqual([1, 0, 0, 0]);
    expect(() => bigIntToBytesBE(0x100000000n, 4)).toThrow();
  });

  test('timingSafeEqual', () => {
    expect(timingSafeEqual(new Uint8Array(4), new Uint8Array(4))).toBe(true);
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false);
    expect(timingSafeEqual(new Uint8Array(1), new Uint8Array(2))).toBe(false);
  });

  test('concat', () => {
    expect(Array.from(concat([new Uint8Array([1]), new Uint8Array([2, 3])]))).toEqual([1, 2, 3]);
  });
});

describe('abridged framer', () => {
  test('small frames: magic once, 1-byte lengths', () => {
    const f = new AbridgedFramer();
    const p1 = crypto.getRandomValues(new Uint8Array(64));
    const p2 = crypto.getRandomValues(new Uint8Array(128));
    const wire = concat([f.encodeFrame(p1), f.encodeFrame(p2)]);
    // first byte is the 0xef magic
    expect(wire[0]).toBe(0xef);
    expect(wire[1]).toBe(64 / 4);
    const reader = new AbridgedFramer();
    // the server never echoes the magic; readers start after it
    reader.push(wire.subarray(1));
    const f1 = reader.next()!;
    expect(Array.from(f1)).toEqual(Array.from(p1));
    const f2 = reader.next()!;
    expect(Array.from(f2)).toEqual(Array.from(p2));
    expect(reader.next()).toBeNull();
  });

  test('large frames use the 0x7f extended header', () => {
    const f = new AbridgedFramer();
    // workerd caps getRandomValues at 64 KiB — build a larger buffer in chunks
    const payload = new Uint8Array(1 << 16);
    for (let off = 0; off < payload.length; off += 4096) {
      payload.set(crypto.getRandomValues(new Uint8Array(4096)), off);
    }
    const wire = f.encodeFrame(payload);
    expect(wire[0]).toBe(0xef);
    expect(wire[1]).toBe(0x7f);
    expect(wire[2]).toBe((1 << 16) / 4 & 0xff);
    const reader = new AbridgedFramer();
    reader.push(wire.subarray(1));
    expect(reader.next()!.length).toBe(1 << 16);
    expect(reader.next()).toBeNull();
  });

  test('split chunks across reads', () => {
    const payload = crypto.getRandomValues(new Uint8Array(500));
    const writer = new AbridgedFramer();
    const wire = writer.encodeFrame(payload);
    const reader = new AbridgedFramer();
    expect(reader.next()).toBeNull();
    reader.push(wire.subarray(1, 10)); // skip magic
    expect(reader.next()).toBeNull();
    reader.push(wire.subarray(10, 300));
    expect(reader.next()).toBeNull();
    reader.push(wire.subarray(300));
    expect(Array.from(reader.next()!)).toEqual(Array.from(payload));
  });

  test('zero-length payload allowed', () => {
    const f = new AbridgedFramer();
    const wire = f.encodeFrame(new Uint8Array(0));
    const reader = new AbridgedFramer();
    reader.push(wire.subarray(1));
    expect(reader.next()!.length).toBe(0);
  });
});

describe('gzip', () => {
  test('gunzip round-trip via CompressionStream', async () => {
    const data = crypto.getRandomValues(new Uint8Array(4096));
    const compressed = await new Response(
      new Response(data.buffer as ArrayBuffer).body!.pipeThrough(new CompressionStream('gzip')),
    ).arrayBuffer();
    const gz = new Uint8Array(compressed);
    expect(Array.from(await gunzip(gz))).toEqual(Array.from(data));
  });
});

describe('TL writer/reader', () => {
  test('primitives round-trip', () => {
    const w = new TlWriter();
    w.int32(-12345);
    w.int64(-4611686018427387904n);
    w.uint64(0xffffffffffffffffn);
    w.string('héllo wörld');
    w.bytes(new Uint8Array(300).fill(7));
    w.double(3.14159);
    w.vectorHeader(3);
    w.int32(1);
    w.int32(2);
    w.int32(3);
    const buf = w.finish();
    const r = new TlReader(buf);
    expect(r.int32()).toBe(-12345);
    expect(r.int64()).toBe(-4611686018427387904n);
    expect(r.uint64()).toBe(0xffffffffffffffffn);
    expect(r.string()).toBe('héllo wörld');
    expect(r.bytes().length).toBe(300);
    expect(r.double()).toBeCloseTo(3.14159);
    expect(r.int32()).toBe(0x1cb5c415);
    expect(r.vectorLength()).toBe(3);
    expect([r.int32(), r.int32(), r.int32()]).toEqual([1, 2, 3]);
    expect(r.remaining).toBe(0);
  });

  test('reader bounds checking', () => {
    const r = new TlReader(new Uint8Array(3));
    expect(() => r.int32()).toThrow(TlError);
    const r2 = new TlReader(new Uint8Array([10, 1, 2]));
    expect(() => r2.bytes()).toThrow(TlError);
  });

  test('string alignment matches the 4-byte TL rule', () => {
    const w = new TlWriter();
    w.string('a'); // 1 char -> 1 + 1 + 2 pad = 4
    w.int32(0xdeadbeef | 0);
    expect(w.length).toBe(8);
  });
});

describe('bigint math / factorization', () => {
  test('modPow matches known values', () => {
    expect(modPow(2n, 10n, 1000n)).toBe(24n);
    expect(modPow(2n, 256n, 0xffffffffn)).toBe(1n);
    // Fermat
    const p = 65537n;
    expect(modPow(1234567n, p - 1n, p)).toBe(1n);
  });

  test('isProbablyPrime', () => {
    expect(isProbablyPrime(65537n)).toBe(true);
    expect(isProbablyPrime(1000000007n)).toBe(true);
    expect(isProbablyPrime(1000000000n)).toBe(false);
  });

  test('factorizePQ splits semiprimes', () => {
    // 2147483629 * (2^31-1) — both prime, product fits in 63 bits
    const small = 2147483629n;
    const large = 2147483647n;
    const pq = small * large;
    const bytes = bigIntToBytesBE(pq, 8);
    const { p: fp, q: fq } = factorizePQ(bytes);
    expect(bytesToBigIntBE(fp)).toBe(small);
    expect(bytesToBigIntBE(fq)).toBe(large);
  });
});

describe('schema decoders', () => {
  test('resPQ decode', () => {
    const w = new TlWriter();
    const nonce = crypto.getRandomValues(new Uint8Array(16));
    const serverNonce = crypto.getRandomValues(new Uint8Array(16));
    const pq = new Uint8Array([0x12, 0x34, 0x56, 0x78, 0x9a]);
    w.id(C.resPQ);
    w.int128Bytes(nonce);
    w.int128Bytes(serverNonce);
    w.bytes(pq);
    w.vectorHeader(2);
    w.int64(-1n);
    w.int64(-2n);
    const r = new TlReader(w.finish());
    expect(r.uint32()).toBe(C.resPQ >>> 0);
    const res = decodeResPQ(r);
    expect(Array.from(res.nonce)).toEqual(Array.from(nonce));
    expect(Array.from(res.serverNonce)).toEqual(Array.from(serverNonce));
    expect(Array.from(res.pq)).toEqual(Array.from(pq));
    expect(res.serverKeyFingerprints).toEqual([-1n, -2n]);
  });
});

describe('MTProto 2.0 KDF', () => {
  test('kdf2 client/server directions differ and are self-consistent', async () => {
    const authKey = crypto.getRandomValues(new Uint8Array(256));
    const msgKey = crypto.getRandomValues(new Uint8Array(16));
    const client = await kdf2(authKey, msgKey, false);
    const server = await kdf2(authKey, msgKey, true);
    expect(toHex(client.aesKey)).not.toBe(toHex(server.aesKey));
    expect(client.aesKey.length).toBe(32);
    expect(client.aesIv.length).toBe(32);
    // Documented derivation, checked field by field (client→server, x=0):
    const { sha256: sha } = await import('../../src/mtproto/sha');
    const a = await sha(concat([msgKey, authKey.subarray(0, 36)]));
    const b = await sha(concat([authKey.subarray(40, 76), msgKey]));
    const key = concat([a.subarray(0, 8), b.subarray(8, 24), a.subarray(24, 32)]);
    expect(toHex(key)).toBe(toHex(client.aesKey));
  });

  test('IGE-encrypted payload with kdf2 keys round-trips', async () => {
    const authKey = crypto.getRandomValues(new Uint8Array(256));
    const msgKey = crypto.getRandomValues(new Uint8Array(16));
    const { aesKey, aesIv } = await kdf2(authKey, msgKey, false);
    const data = crypto.getRandomValues(new Uint8Array(1024));
    const ct = createIge(aesKey, aesIv).encrypt(data);
    expect(toHex(createIge(aesKey, aesIv).decrypt(ct))).toBe(toHex(data));
  });
});
