import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hs } from './encoding.js';
import { G, inRange, msm, q } from './group.js';
import { randomScalar } from './random.js';
const PointClass = secp256k1.Point;
export function provePok(x, ctx, rnd) {
  if (typeof x !== 'bigint' || x < 1n || x >= q) throw new RangeError('provePok: x must lie in [1, q)');
  const X = G.multiply(x);
  const w = randomScalar(rnd);
  const T = G.multiply(w);
  const c = hs('pok', ...ctx, X, T);
  return { c, s: (w + c * x) % q };
}
export function verifyPok(X, proof, ctx) {
  try {
    if (!(X instanceof PointClass) || X.is0()) return false;
    const { c, s } = proof;
    if (!inRange(c) || !inRange(s)) return false;
    const T = msm([G, X], [s, (q - c) % q]);
    return hs('pok', ...ctx, X, T) === c;
  } catch {
    return false;
  }
}
