import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
const Point = secp256k1.Point;
const q = Point.Fn.ORDER;
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const INDEX = new Map([...ALPHABET].map((c, i) => [c, i]));
export const b64u = {
  encode(bytes) {
    let out = '';
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += ALPHABET[n >> 18];
      out += ALPHABET[(n >> 12) & 63];
      out += ALPHABET[(n >> 6) & 63];
      out += ALPHABET[n & 63];
    }
    const rest = bytes.length - i;
    if (rest === 1) {
      const n = bytes[i] << 16;
      out += ALPHABET[n >> 18] + ALPHABET[(n >> 12) & 63];
    } else if (rest === 2) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out += ALPHABET[n >> 18] + ALPHABET[(n >> 12) & 63] + ALPHABET[(n >> 6) & 63];
    }
    return out;
  },
  decode(s) {
    if (typeof s !== 'string') throw new TypeError('base64url: not a string');
    if (s.length % 4 === 1) throw new RangeError('base64url: invalid length');
    const values = [];
    for (const c of s) {
      const v = INDEX.get(c);
      if (v === undefined) throw new RangeError('base64url: invalid character');
      values.push(v);
    }
    if (values.length !== s.length) throw new RangeError('base64url: invalid character');
    const out = new Uint8Array(Math.floor((s.length * 3) / 4));
    let o = 0;
    let i = 0;
    for (; i + 3 < values.length; i += 4) {
      const n = (values[i] << 18) | (values[i + 1] << 12) | (values[i + 2] << 6) | values[i + 3];
      out[o++] = n >> 16;
      out[o++] = (n >> 8) & 255;
      out[o++] = n & 255;
    }
    const rest = values.length - i;
    if (rest === 2) {
      const n = (values[i] << 6) | values[i + 1];
      if (n & 15) throw new RangeError('base64url: non-canonical final character');
      out[o++] = n >> 4;
    } else if (rest === 3) {
      const n = (values[i] << 12) | (values[i + 1] << 6) | values[i + 2];
      if (n & 3) throw new RangeError('base64url: non-canonical final character');
      out[o++] = n >> 10;
      out[o++] = (n >> 2) & 255;
    }
    return out;
  },
};
function scalarBytes(k) {
  if (typeof k !== 'bigint' || k < 0n || k >= q) throw new RangeError('scalar out of range [0, q)');
  const out = new Uint8Array(32);
  let v = k;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}
export function encodePoint(P) {
  if (P.is0()) throw new RangeError('the identity point has no encoding');
  return b64u.encode(P.toBytes(true));
}
export function decodePoint(s) {
  if (typeof s !== 'string' || s.length !== 44) throw new RangeError('point: expected 44 characters');
  const bytes = b64u.decode(s);
  const P = Point.fromBytes(bytes);
  P.assertValidity();
  if (P.is0()) throw new RangeError('point: identity rejected');
  return P;
}
export function encodeScalar(k) {
  return b64u.encode(scalarBytes(k));
}
export function decodeScalar(s) {
  if (typeof s !== 'string' || s.length !== 43) throw new RangeError('scalar: expected 43 characters');
  const bytes = b64u.decode(s);
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  if (v >= q) throw new RangeError('scalar: not below the group order');
  return v;
}
function u32be(n) {
  return Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
}
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
function partBytes(p) {
  if (p instanceof Uint8Array) return p;
  if (typeof p === 'string') {
    if (LONE_SURROGATE.test(p)) throw new RangeError('hs: string is not well-formed UTF-16');
    return utf8ToBytes(p);
  }
  if (typeof p === 'bigint') return scalarBytes(p);
  if (typeof p === 'number') {
    if (!Number.isSafeInteger(p)) throw new RangeError('hs: numbers must be safe integers');
    return utf8ToBytes(String(p));
  }
  return p.is0() ? new Uint8Array(33) : p.toBytes(true);
}
export function hs(...parts) {
  const chunks = [];
  for (const p of parts) {
    const bytes = partBytes(p);
    chunks.push(u32be(bytes.length), bytes);
  }
  const digest = sha256(concatBytes(...chunks));
  let v = 0n;
  for (const b of digest) v = (v << 8n) | BigInt(b);
  return v % q;
}
