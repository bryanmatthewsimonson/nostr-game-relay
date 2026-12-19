import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { dealerRandom, dealerBox, getPublicKey, rulesHash } from '../src/protocol.js';
import { packetOrder } from '../src/packet.js';
import vector from './vector.json' with { type: 'json' };

test('published draw vector, fresh counters for each stream', () => {
  const seed = Buffer.from(vector.seed, 'hex');
  assert.equal(createHash('sha256').update(seed).digest('hex'), vector.hash);
  assert.equal(getPublicKey(dealerBox(seed)), vector.box);
  assert.equal(rulesHash({}), vector.rules);
  const fresh = () => dealerRandom(seed, vector.entropy, vector.label);
  const rng = fresh();
  assert.deepEqual(vector.words.map(() => rng.int(2 ** 32)), vector.words);
  assert.deepEqual(packetOrder({ id: 'bag', size: 8 }, fresh()), vector.order);
});
