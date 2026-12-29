/**
 * AES-256 in Infinite Garble Extension (IGE) mode — MTProto's cipher.
 *
 * IV is 32 bytes: iv[0..15] = the previous ciphertext block ("y"),
 * iv[16..31] = the previous plaintext block ("x").
 *   encryption: c_i = E(p_i ⊕ c_{i-1}) ⊕ p_{i-1}
 *   decryption: p_i = D(c_i ⊕ p_{i-1}) ⊕ c_{i-1}
 *
 * This matches OpenSSL's `aes-256-ige` convention exactly; the oracle fixtures
 * used by `tests/unit/aes-ige.test.ts` are generated with OpenSSL via Node.
 */
import { decryptBlock, encryptBlock, expandKey256, type AesKeySchedule } from './aes';

export interface IgeCipher {
  encrypt(plaintext: Uint8Array): Uint8Array;
  decrypt(ciphertext: Uint8Array): Uint8Array;
}

/** Create an AES-256-IGE cipher. `iv` must be 32 bytes; data lengths must be multiples of 16. */
export function createIge(key: Uint8Array, iv: Uint8Array): IgeCipher {
  if (key.length !== 32) throw new Error('IGE key must be 32 bytes');
  if (iv.length !== 32) throw new Error('IGE iv must be 32 bytes');
  const ks: AesKeySchedule = expandKey256(key);

  function process(data: Uint8Array, encrypt: boolean): Uint8Array {
    if (data.length % 16 !== 0) {
      throw new Error('IGE input length must be a multiple of 16');
    }
    const out = new Uint8Array(data.length);
    // cPrev = previous ciphertext block (starts as iv[0..15])
    // pPrev = previous plaintext block  (starts as iv[16..31])
    let c0 = iv[0]!, c1 = iv[1]!, c2 = iv[2]!, c3 = iv[3]!;
    let c4 = iv[4]!, c5 = iv[5]!, c6 = iv[6]!, c7 = iv[7]!;
    let c8 = iv[8]!, c9 = iv[9]!, c10 = iv[10]!, c11 = iv[11]!;
    let c12 = iv[12]!, c13 = iv[13]!, c14 = iv[14]!, c15 = iv[15]!;
    let p0 = iv[16]!, p1 = iv[17]!, p2 = iv[18]!, p3 = iv[19]!;
    let p4 = iv[20]!, p5 = iv[21]!, p6 = iv[22]!, p7 = iv[23]!;
    let p8 = iv[24]!, p9 = iv[25]!, p10 = iv[26]!, p11 = iv[27]!;
    let p12 = iv[28]!, p13 = iv[29]!, p14 = iv[30]!, p15 = iv[31]!;

    const buf = new Uint8Array(16);
    for (let off = 0; off < data.length; off += 16) {
      const i0 = data[off]!, i1 = data[off + 1]!, i2 = data[off + 2]!, i3 = data[off + 3]!;
      const i4 = data[off + 4]!, i5 = data[off + 5]!, i6 = data[off + 6]!, i7 = data[off + 7]!;
      const i8 = data[off + 8]!, i9 = data[off + 9]!, i10 = data[off + 10]!, i11 = data[off + 11]!;
      const i12 = data[off + 12]!, i13 = data[off + 13]!, i14 = data[off + 14]!, i15 = data[off + 15]!;

      if (encrypt) {
        buf[0] = i0 ^ c0; buf[1] = i1 ^ c1; buf[2] = i2 ^ c2; buf[3] = i3 ^ c3;
        buf[4] = i4 ^ c4; buf[5] = i5 ^ c5; buf[6] = i6 ^ c6; buf[7] = i7 ^ c7;
        buf[8] = i8 ^ c8; buf[9] = i9 ^ c9; buf[10] = i10 ^ c10; buf[11] = i11 ^ c11;
        buf[12] = i12 ^ c12; buf[13] = i13 ^ c13; buf[14] = i14 ^ c14; buf[15] = i15 ^ c15;
        encryptBlock(buf, ks);
        const o0 = buf[0] ^ p0, o1 = buf[1] ^ p1, o2 = buf[2] ^ p2, o3 = buf[3] ^ p3;
        const o4 = buf[4] ^ p4, o5 = buf[5] ^ p5, o6 = buf[6] ^ p6, o7 = buf[7] ^ p7;
        const o8 = buf[8] ^ p8, o9 = buf[9] ^ p9, o10 = buf[10] ^ p10, o11 = buf[11] ^ p11;
        const o12 = buf[12] ^ p12, o13 = buf[13] ^ p13, o14 = buf[14] ^ p14, o15 = buf[15] ^ p15;
        out[off] = o0!; out[off + 1] = o1!; out[off + 2] = o2!; out[off + 3] = o3!;
        out[off + 4] = o4!; out[off + 5] = o5!; out[off + 6] = o6!; out[off + 7] = o7!;
        out[off + 8] = o8!; out[off + 9] = o9!; out[off + 10] = o10!; out[off + 11] = o11!;
        out[off + 12] = o12!; out[off + 13] = o13!; out[off + 14] = o14!; out[off + 15] = o15!;
        // update chains
        p0 = i0; p1 = i1; p2 = i2; p3 = i3; p4 = i4; p5 = i5; p6 = i6; p7 = i7;
        p8 = i8; p9 = i9; p10 = i10; p11 = i11; p12 = i12; p13 = i13; p14 = i14; p15 = i15;
        c0 = o0!; c1 = o1!; c2 = o2!; c3 = o3!; c4 = o4!; c5 = o5!; c6 = o6!; c7 = o7!;
        c8 = o8!; c9 = o9!; c10 = o10!; c11 = o11!; c12 = o12!; c13 = o13!; c14 = o14!; c15 = o15!;
      } else {
        // p_i = D(c_i ⊕ p_{i-1}) ⊕ c_{i-1}
        buf[0] = i0 ^ p0; buf[1] = i1 ^ p1; buf[2] = i2 ^ p2; buf[3] = i3 ^ p3;
        buf[4] = i4 ^ p4; buf[5] = i5 ^ p5; buf[6] = i6 ^ p6; buf[7] = i7 ^ p7;
        buf[8] = i8 ^ p8; buf[9] = i9 ^ p9; buf[10] = i10 ^ p10; buf[11] = i11 ^ p11;
        buf[12] = i12 ^ p12; buf[13] = i13 ^ p13; buf[14] = i14 ^ p14; buf[15] = i15 ^ p15;
        decryptBlock(buf, ks);
        const o0 = buf[0] ^ c0, o1 = buf[1] ^ c1, o2 = buf[2] ^ c2, o3 = buf[3] ^ c3;
        const o4 = buf[4] ^ c4, o5 = buf[5] ^ c5, o6 = buf[6] ^ c6, o7 = buf[7] ^ c7;
        const o8 = buf[8] ^ c8, o9 = buf[9] ^ c9, o10 = buf[10] ^ c10, o11 = buf[11] ^ c11;
        const o12 = buf[12] ^ c12, o13 = buf[13] ^ c13, o14 = buf[14] ^ c14, o15 = buf[15] ^ c15;
        out[off] = o0!; out[off + 1] = o1!; out[off + 2] = o2!; out[off + 3] = o3!;
        out[off + 4] = o4!; out[off + 5] = o5!; out[off + 6] = o6!; out[off + 7] = o7!;
        out[off + 8] = o8!; out[off + 9] = o9!; out[off + 10] = o10!; out[off + 11] = o11!;
        out[off + 12] = o12!; out[off + 13] = o13!; out[off + 14] = o14!; out[off + 15] = o15!;
        // update chains: p chain becomes the plaintext output, c chain the input
        p0 = o0!; p1 = o1!; p2 = o2!; p3 = o3!; p4 = o4!; p5 = o5!; p6 = o6!; p7 = o7!;
        p8 = o8!; p9 = o9!; p10 = o10!; p11 = o11!; p12 = o12!; p13 = o13!; p14 = o14!; p15 = o15!;
        c0 = i0; c1 = i1; c2 = i2; c3 = i3; c4 = i4; c5 = i5; c6 = i6; c7 = i7;
        c8 = i8; c9 = i9; c10 = i10; c11 = i11; c12 = i12; c13 = i13; c14 = i14; c15 = i15;
      }
    }
    return out;
  }

  return {
    encrypt(data) {
      return process(data, true);
    },
    decrypt(data) {
      return process(data, false);
    },
  };
}
