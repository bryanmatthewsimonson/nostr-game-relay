import { encodeScalar, decodeScalar } from './encoding.js';
export { G } from './group.js';
export { randomScalar } from './random.js';
export { encodePoint, decodePoint } from './encoding.js';
export { provePok, verifyPok } from './pok.js';
export const encodePok = (proof) => ({ c: encodeScalar(proof.c), s: encodeScalar(proof.s) });
export function decodePok(value) {
  if (!value || Array.isArray(value) || Object.keys(value).sort().join(',') !== 'c,s')
    throw Error('Invalid proof fields');
  return { c: decodeScalar(value.c), s: decodeScalar(value.s) };
}
export function jointKey(keys) {
  if (!keys.length) throw Error('Empty deck key list');
  return keys.slice(1).reduce((sum, key) => sum.add(key), keys[0]);
}
