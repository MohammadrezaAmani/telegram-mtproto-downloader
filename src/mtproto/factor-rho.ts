/**
 * Pollard's rho factorization for the MTProto `pq` proof of work.
 * `pq` is ≤ 2^63-1 (product of two odd primes), so rho converges in µs-ms.
 */
import { bytesToBigIntBE, bigIntToBytesBE } from '../util/bytes';

/** Find p < q with p*q == n. Throws if n is not a semiprime of this shape. */
export function factorizePQ(nBytesBE: Uint8Array): { p: Uint8Array; q: Uint8Array } {
  const n = bytesToBigIntBE(nBytesBE);
  if (n <= 3n || n % 2n === 0n) throw new Error('pq is not an odd semiprime');

  const g = (x: bigint, c: bigint): bigint => {
    // (x*x + c) mod n without huge intermediates: x < n <= 2^63, so x*x fits.
    return (x * x + c) % n;
  };

  let c = 1n;
  for (;;) {
    let x = 2n;
    let y = 2n;
    let d = 1n;
    for (let iter = 0; d === 1n; iter++) {
      x = g(x, c);
      y = g(g(y, c), c);
      const diff = x > y ? x - y : y - x;
      d = gcd(diff, n);
      if (iter > 5_000_000) throw new Error('pollard rho failed to converge');
    }
    if (d !== n) {
      const p = d;
      const q = n / d;
      if (p * q !== n) throw new Error('factorization mismatch');
      const small = p < q ? p : q;
      const large = p < q ? q : p;
      return {
        p: bigIntToBytesBE(small, (small.toString(2).length + 7) >> 3),
        q: bigIntToBytesBE(large, (large.toString(2).length + 7) >> 3),
      };
    }
    c++; // retry with different polynomial
  }
}

function gcd(a: bigint, b: bigint): bigint {
  while (b !== 0n) {
    const t = b;
    b = a % b;
    a = t;
  }
  return a;
}
