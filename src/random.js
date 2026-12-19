import { secp256k1 } from '@noble/curves/secp256k1.js';
const q = secp256k1.Point.Fn.ORDER;
export function randomScalar(rnd) {
  for (;;) {
    const bytes = rnd(48);
    if (bytes.length !== 48) throw new RangeError('random source returned the wrong number of bytes');
    let v = 0n;
    for (const b of bytes) v = (v << 8n) | BigInt(b);
    const k = v % q;
    if (k !== 0n) return k;
  }
}
export function randomIndex(rnd, k) {
  if (!Number.isSafeInteger(k) || k < 1 || k > 2 ** 32)
    throw new RangeError('randomIndex: k must be an integer in [1, 2^32]');
  const limit = Math.floor(2 ** 32 / k) * k;
  for (;;) {
    const bytes = rnd(4);
    if (bytes.length !== 4) throw new RangeError('random source returned the wrong number of bytes');
    const v = bytes[0] * 2 ** 24 + ((bytes[1] << 16) | (bytes[2] << 8) | bytes[3]);
    if (v < limit) return v % k;
  }
}
