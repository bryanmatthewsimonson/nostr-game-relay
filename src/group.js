import { pippenger } from '@noble/curves/abstract/curve.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
const PointClass = secp256k1.Point;
export const G = PointClass.BASE;
export const q = PointClass.Fn.ORDER;
export function inRange(k) {
  return typeof k === 'bigint' && k >= 0n && k < q;
}
export function msm(points, scalars) {
  if (points.length !== scalars.length) throw new RangeError('msm: points and scalars differ in length');
  for (const k of scalars) {
    if (typeof k !== 'bigint' || k < 0n || k >= q)
      throw new RangeError('msm: scalar out of range [0, q)');
  }
  const ps = [];
  const ks = [];
  for (let i = 0; i < points.length; i++) {
    const P = points[i];
    const k = scalars[i];
    if (k === 0n || P.is0()) continue;
    ps.push(P);
    ks.push(k);
  }
  return pippenger(PointClass, ps, ks);
}
