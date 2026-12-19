import { canonicalJson } from './kit.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { rulesHash } from './lobby.js';
import { getConversationKey, nip44Encrypt } from './nip44.js';
import { finalizeEvent, getPublicKey, isHex64, sha256Hex, verifyEvent } from './nostr.js';
export const DEAL_COMMIT = 7464,
  DEAL_INTENT = 7465,
  DEAL_RECEIPT = 7466;
export function checkDealer(ok) {
  if (!ok) throw Error('Invalid dealer agreement, receipt or move');
}
export function dealerSecret(hex) {
  checkDealer(isHex64(hex));
  return hexToBytes(hex);
}
export function dealerHex(key) {
  return bytesToHex(key);
}
export function dealerHash(obj) {
  return sha256Hex(utf8ToBytes(canonicalJson(obj)));
}
export function dealerBox(seed) {
  return hmac(sha256, seed, utf8ToBytes('bg-dealer-v1/box'));
}
export function commitment(t, seed, time) {
  return {
    kind: DEAL_COMMIT,
    created_at: time,
    tags: [
      ['a', t.address],
      ['rules', rulesHash(t.rules)],
      ['v', t.game, t.version],
    ],
    content: canonicalJson({ box: getPublicKey(dealerBox(seed)), hash: sha256Hex(seed) }),
  };
}
export function readCommit(t, c) {
  checkDealer(
    t.referee?.dealer && c.kind === DEAL_COMMIT && c.pubkey === t.referee.key && verifyEvent(c),
  );
  checkDealer(
    canonicalJson(c.tags) ===
      canonicalJson([
        ['a', t.address],
        ['rules', rulesHash(t.rules)],
        ['v', t.game, t.version],
      ]),
  );
  const { box, hash } = JSON.parse(c.content);
  checkDealer(isHex64(box) && isHex64(hash) && canonicalJson({ box, hash }) === c.content);
  return { box, hash };
}
export function dealSeed(join, commitId) {
  const tags = join.tags.filter((t) => t[0] === 'deal');
  const seed = tags[0]?.[2];
  checkDealer(tags.length === 1 && tags[0]?.length === 3 && tags[0][1] === commitId && isHex64(seed));
  return seed;
}
export function dealerRandom(seed, entropy, label) {
  let counter = 0;
  const key = hmac(sha256, seed, utf8ToBytes(canonicalJson(['bg-dealer-v1', entropy, label])));
  const next = () => new DataView(hmac(sha256, key, utf8ToBytes(String(counter++))).buffer).getUint32(0);
  const rng = {
    int(n) {
      checkDealer(Number.isSafeInteger(n) && n > 0 && n <= 4294967296);
      const bound = 4294967296 - (4294967296 % n);
      let v = next();
      while (v >= bound) v = next();
      return v % n;
    },
    float() {
      return next() / 4294967296;
    },
    pick(list) {
      return list[rng.int(list.length)];
    },
    fork(sub) {
      return dealerRandom(key, entropy, sub);
    },
  };
  return rng;
}
export function dealerIntent(root, prev, box, sk, decision, time, rnd) {
  const tags = [
    ['e', root.id],
    ['prev', prev],
  ];
  return finalizeEvent(
    {
      kind: DEAL_INTENT,
      created_at: time,
      tags,
      content: nip44Encrypt(
        canonicalJson([root.id, prev, decision]),
        getConversationKey(sk, box),
        rnd(32),
      ),
    },
    sk,
    rnd,
  );
}
