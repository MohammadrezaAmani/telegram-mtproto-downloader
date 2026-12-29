/**
 * BigInt modular arithmetic for the MTProto DH handshake and RSA.
 * Native BigInt (available in Workers) keeps this dependency-free.
 */

/** Modular exponentiation with a non-negative modulus. */
export function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus <= 0n) throw new Error('modulus must be positive');
  let result = 1n;
  let b = base % modulus;
  if (b < 0n) b += modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) {
      result = (result * b) % modulus;
    }
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

/** Random BigInt in [minInclusive, maxInclusive] with `bits` of entropy. */
export function randomBigIntInclusive(minInclusive: bigint, maxInclusive: bigint, bits: number): bigint {
  const range = maxInclusive - minInclusive + 1n;
  if (range <= 0n) throw new Error('empty range');
  const words = Math.ceil(bits / 32);
  const buf = new Uint8Array(words * 4);
  for (;;) {
    crypto.getRandomValues(buf);
    let v = 0n;
    for (const b of buf) v = (v << 8n) | BigInt(b);
    v %= range;
    const candidate = minInclusive + v;
    if (candidate >= minInclusive && candidate <= maxInclusive) {
      return candidate;
    }
  }
}

/** Miller-Rabin primality test with `rounds` random witnesses. */
export function isProbablyPrime(n: bigint, rounds = 32): boolean {
  if (n < 2n) return false;
  for (const p of [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n]) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  let d = n - 1n;
  let r = 0n;
  while (d % 2n === 0n) {
    d >>= 1n;
    r++;
  }
  const smallPrimes = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n, 59n, 61n, 67n, 71n, 73n, 79n, 83n, 89n, 97n];
  for (let i = 0; i < rounds; i++) {
    // Cycle deterministic small witnesses first (fast rejection), then random.
    const a = i < smallPrimes.length ? smallPrimes[i]! : randomBigIntInclusive(2n, n - 2n, 64);
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let ok = false;
    for (let j = 1n; j < r; j++) {
      x = (x * x) % n;
      if (x === n - 1n) {
        ok = true;
        break;
      }
    }
    if (!ok) return false;
  }
  return true;
}
