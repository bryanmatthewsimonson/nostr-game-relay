import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const EVENT_KEYS = ['content', 'created_at', 'id', 'kind', 'pubkey', 'sig', 'tags'];
export function isHex64(s) {
  return typeof s === 'string' && HEX64.test(s);
}
export function getPublicKey(sk) {
  return bytesToHex(schnorr.getPublicKey(sk));
}
export function sha256Hex(bytes) {
  return bytesToHex(sha256(bytes));
}
export function eventId(pubkey, t) {
  const text = JSON.stringify([0, pubkey, t.created_at, t.kind, t.tags, t.content]);
  return bytesToHex(sha256(utf8ToBytes(text)));
}
export function finalizeEvent(t, sk, rnd) {
  const aux = rnd(32);
  if (aux.length !== 32) throw new RangeError('random source returned the wrong number of bytes');
  const pubkey = getPublicKey(sk);
  const id = eventId(pubkey, t);
  const sig = bytesToHex(schnorr.sign(hexToBytes(id), sk, aux));
  return { kind: t.kind, created_at: t.created_at, tags: t.tags, content: t.content, id, pubkey, sig };
}
function wellFormedTags(tags) {
  if (!Array.isArray(tags)) return false;
  for (let i = 0; i < tags.length; i++) {
    if (!(i in tags)) return false;
    const tag = tags[i];
    if (!Array.isArray(tag)) return false;
    for (let j = 0; j < tag.length; j++) {
      if (!(j in tag) || typeof tag[j] !== 'string') return false;
    }
  }
  return true;
}
export function verifyEvent(ev) {
  try {
    if (typeof ev !== 'object' || ev === null || Array.isArray(ev)) return false;
    const keys = Object.keys(ev).sort();
    if (keys.length !== EVENT_KEYS.length || keys.some((k, i) => k !== EVENT_KEYS[i])) return false;
    const e = ev;
    const { id, pubkey, created_at, kind, tags, content, sig } = e;
    if (!isHex64(id) || !isHex64(pubkey)) return false;
    if (typeof sig !== 'string' || !HEX128.test(sig)) return false;
    if (typeof kind !== 'number' || !Number.isInteger(kind) || kind < 0 || kind > 65535) return false;
    if (typeof created_at !== 'number' || !Number.isSafeInteger(created_at) || created_at < 0)
      return false;
    if (!wellFormedTags(tags) || typeof content !== 'string') return false;
    if (eventId(pubkey, { kind, created_at, tags, content }) !== id) return false;
    return schnorr.verify(hexToBytes(sig), hexToBytes(id), hexToBytes(pubkey));
  } catch {
    return false;
  }
}
export function eventBytes(ev) {
  return utf8ToBytes(JSON.stringify(ev)).length;
}
