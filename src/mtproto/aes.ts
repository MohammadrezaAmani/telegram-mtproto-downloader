/**
 * Clean-room AES-256 (FIPS-197) block cipher implementation.
 *
 * All tables (S-box, inverse S-box, GF(2^8) multiplication tables) are derived
 * programmatically from the Rijndael definition — multiplicative inverse over
 * GF(2^8) composed with the affine transform — so nothing is transcribed from
 * third-party code. Correctness is enforced by NIST FIPS-197 / SP 800-38A test
 * vectors in `tests/unit/aes.test.ts` and cross-checked in CI against an
 * independent implementation (see RESEARCH.md §7).
 *
 * This is the only place where a WebCrypto primitive is unavailable: MTProto
 * requires AES in IGE mode, which WebCrypto does not expose.
 */

// ---------------------------------------------------------------------------
// GF(2^8) arithmetic, generator 0x03. exp/log give O(1) multiplicative inverse.
// ---------------------------------------------------------------------------

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x ^= xtime(x); // multiply by generator 0x03: x * 3 = x ^ (x << 1)
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
}

/** Multiply in GF(2^8). */
export function gmul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a]! + LOG[b]!]!;
}

function xtime(x: number): number {
  return ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff;
}

// ---------------------------------------------------------------------------
// S-boxes, derived from the definition (inverse + affine transform).
// ---------------------------------------------------------------------------

const SBOX = new Uint8Array(256);
const INV_SBOX = new Uint8Array(256);
{
  for (let i = 0; i < 256; i++) {
    const inv = i === 0 ? 0 : EXP[255 - LOG[i]!]!;
    const b = inv;
    const s =
      (b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63) & 0xff;
    SBOX[i] = s;
    INV_SBOX[s] = i;
  }
}
function rotl8(b: number, n: number): number {
  return ((b << n) | (b >>> (8 - n))) & 0xff;
}

// Multiplication tables for MixColumns / InvMixColumns (speed).
const MUL2 = new Uint8Array(256);
const MUL3 = new Uint8Array(256);
const MUL9 = new Uint8Array(256);
const MUL11 = new Uint8Array(256);
const MUL13 = new Uint8Array(256);
const MUL14 = new Uint8Array(256);
for (let i = 0; i < 256; i++) {
  MUL2[i] = gmul(i, 2);
  MUL3[i] = gmul(i, 3);
  MUL9[i] = gmul(i, 9);
  MUL11[i] = gmul(i, 11);
  MUL13[i] = gmul(i, 13);
  MUL14[i] = gmul(i, 14);
}

// ---------------------------------------------------------------------------
// Key expansion (AES-256: Nk=8, Nb=4, Nr=14 -> 60 32-bit round-key words).
// Round keys stored as 240 bytes (15 * 16) laid out per round like the state:
// byte r*16 + c*4 + i = word w[r*4+c] byte i (FIPS byte order).
// ---------------------------------------------------------------------------

const RCON = new Uint8Array(16);
{
  let r = 1;
  for (let i = 1; i < 16; i++) {
    RCON[i] = r;
    r = xtime(r);
  }
}

export interface AesKeySchedule {
  roundKeys: Uint8Array; // 240 bytes
  invRoundKeys: Uint8Array; // 240 bytes, first+last rounds normal, middle reversed
}

/** Expand a 32-byte AES-256 key into round keys for both directions. */
export function expandKey256(key: Uint8Array): AesKeySchedule {
  if (key.length !== 32) throw new Error('AES-256 key must be 32 bytes');

  // Temporal words w[0..59], each a 4-byte array.
  const w: Uint8Array[] = [];
  for (let i = 0; i < 8; i++) {
    w.push(key.slice(i * 4, i * 4 + 4));
  }
  for (let i = 8; i < 60; i++) {
    const temp = w[i - 1]!.slice();
    if (i % 8 === 0) {
      // RotWord + SubWord + Rcon
      const t0 = temp[0]!;
      temp[0] = SBOX[temp[1]!]! ^ RCON[i / 8]!;
      temp[1] = SBOX[temp[2]!]!;
      temp[2] = SBOX[temp[3]!]!;
      temp[3] = SBOX[t0]!;
    } else if (i % 8 === 4) {
      for (let j = 0; j < 4; j++) temp[j] = SBOX[temp[j]!]!;
    }
    const prev = w[i - 8]!;
    w.push(Uint8Array.from([prev[0]! ^ temp[0]!, prev[1]! ^ temp[1]!, prev[2]! ^ temp[2]!, prev[3]! ^ temp[3]!]));
  }

  const roundKeys = new Uint8Array(240);
  for (let r = 0; r < 15; r++) {
    for (let c = 0; c < 4; c++) {
      roundKeys.set(w[r * 4 + c]!, r * 16 + c * 4);
    }
  }

  // Equivalent inverse cipher (FIPS-197 §5.3.5): keep round keys 0 and 14,
  // apply InvMixColumns to the middle ones and use them in reverse order.
  const invRoundKeys = new Uint8Array(240);
  // The straightforward inverse cipher (§5.3) reuses the ORIGINAL round keys
  // in reverse order, so invRoundKeys here is just the forward schedule; the
  // "equivalent" transformed-key form is not used (decryptBlock walks it in
  // reverse).
  invRoundKeys.set(roundKeys);
  return { roundKeys, invRoundKeys };
}

/** XOR 16 bytes of round key into the state (in place). */
function addRoundKey(state: Uint8Array, keys: Uint8Array, round: number): void {
  const off = round * 16;
  for (let i = 0; i < 16; i++) state[i] ^= keys[off + i]!;
}

// State layout: FIPS column-major, but we use a flat 16-byte array where
// byte index = 4*row + col? FIPS uses s[r][c] with bytes filled column-major
// (in[c*4+r]). To keep things simple we operate directly on the byte array in
// its natural "column-major as loaded" order: state[4*c + r] == s[r][c].

/** Encrypt one 16-byte block in place. */
export function encryptBlock(state: Uint8Array, ks: AesKeySchedule): void {
  const rk = ks.roundKeys;
  addRoundKey(state, rk, 0);
  for (let round = 1; round < 14; round++) {
    // SubBytes (in place)
    for (let i = 0; i < 16; i++) state[i] = SBOX[state[i]!]!;
    // ShiftRows: row r (bytes at 4c+r) rotated left by r.
    shiftRows(state);
    // MixColumns
    mixColumns(state);
    addRoundKey(state, rk, round);
  }
  // Final round (no MixColumns)
  for (let i = 0; i < 16; i++) state[i] = SBOX[state[i]!]!;
  shiftRows(state);
  addRoundKey(state, rk, 14);
}

/** Decrypt one 16-byte block in place (plain inverse cipher, FIPS-197 §5.3). */
export function decryptBlock(state: Uint8Array, ks: AesKeySchedule): void {
  const rk = ks.roundKeys;
  addRoundKey(state, rk, 14);
  for (let round = 13; round >= 1; round--) {
    invShiftRows(state);
    for (let i = 0; i < 16; i++) state[i] = INV_SBOX[state[i]!]!;
    addRoundKey(state, rk, round);
    invMixColumns(state);
  }
  invShiftRows(state);
  for (let i = 0; i < 16; i++) state[i] = INV_SBOX[state[i]!]!;
  addRoundKey(state, rk, 0);
}

function shiftRows(s: Uint8Array): void {
  let t: number;
  // Row 1: rotate left by 1  (indices 1,5,9,13)
  t = s[1]!; s[1] = s[5]!; s[5] = s[9]!; s[9] = s[13]!; s[13] = t;
  // Row 2: by 2 (indices 2,6,10,14)
  t = s[2]!; s[2] = s[10]!; s[10] = t;
  t = s[6]!; s[6] = s[14]!; s[14] = t;
  // Row 3: by 3 == rotate right by 1 (indices 3,7,11,15)
  t = s[15]!; s[15] = s[11]!; s[11] = s[7]!; s[7] = s[3]!; s[3] = t;
}

function invShiftRows(s: Uint8Array): void {
  let t: number;
  t = s[13]!; s[13] = s[9]!; s[9] = s[5]!; s[5] = s[1]!; s[1] = t;
  t = s[2]!; s[2] = s[10]!; s[10] = t;
  t = s[6]!; s[6] = s[14]!; s[14] = t;
  t = s[3]!; s[3] = s[7]!; s[7] = s[11]!; s[11] = s[15]!; s[15] = t;
}

function mixColumns(s: Uint8Array): void {
  for (let c = 0; c < 4; c++) {
    const o = c * 4;
    const a0 = s[o]!, a1 = s[o + 1]!, a2 = s[o + 2]!, a3 = s[o + 3]!;
    s[o] = MUL2[a0]! ^ MUL3[a1]! ^ a2 ^ a3;
    s[o + 1] = a0 ^ MUL2[a1]! ^ MUL3[a2]! ^ a3;
    s[o + 2] = a0 ^ a1 ^ MUL2[a2]! ^ MUL3[a3]!;
    s[o + 3] = MUL3[a0]! ^ a1 ^ a2 ^ MUL2[a3]!;
  }
}

function invMixColumns(s: Uint8Array): void {
  for (let c = 0; c < 4; c++) {
    const o = c * 4;
    const a0 = s[o]!, a1 = s[o + 1]!, a2 = s[o + 2]!, a3 = s[o + 3]!;
    s[o] = MUL14[a0]! ^ MUL11[a1]! ^ MUL13[a2]! ^ MUL9[a3]!;
    s[o + 1] = MUL9[a0]! ^ MUL14[a1]! ^ MUL11[a2]! ^ MUL13[a3]!;
    s[o + 2] = MUL13[a0]! ^ MUL9[a1]! ^ MUL14[a2]! ^ MUL11[a3]!;
    s[o + 3] = MUL11[a0]! ^ MUL13[a1]! ^ MUL9[a2]! ^ MUL14[a3]!;
  }
}
