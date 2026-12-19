import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes as rnd } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { RelayPool } from '../src/pool.js';
import { G, randomScalar } from '../src/proof.js';
import { dealerService } from '../src/authority.js';
import { DealerReader, dealerSetup } from '../src/machine.js';
import { admission } from '../src/admission.js';
import {
  finalizeEvent,
  getPublicKey,
  tableTemplate,
  parseTable,
  joinTemplate,
  makeJoinPok,
  signSession,
  rulesHash,
  parseJoin,
  rootTemplate,
  dealerHex,
  verifyEvent,
} from '../src/protocol.js';
import game from './fixture.js';

const modules = new Map([[game.id, game]]);
const url = 'wss://authority.example',
  relays = [url, 'wss://peer.example'];
const now = () => Math.floor(Date.now() / 1000);

async function match(secret, send) {
  const referee = { url, key: getPublicKey(secret), deadline: 86400, dealer: true };
  const people = [0, 1].map((seat) => ({ seat, identity: rnd(32), sessionSk: rnd(32) }));
  const owner = people[0].identity;
  const table = finalizeEvent(
    tableTemplate(
      {
        referee,
        tableId: dealerHex(rnd(12)),
        game: game.id,
        version: game.version,
        seats: 2,
        deadline: 86400,
        invited: [],
        open: 1,
        relays,
        status: 'open',
        rules: {},
      },
      now(),
    ),
    owner,
    rnd,
  );
  const t = parseTable(table);
  const commitment = await send(table, 7464);
  assert.ok(verifyEvent(commitment));
  const joins = [];
  for (const p of people) {
    const session = getPublicKey(p.sessionSk),
      npub = getPublicKey(p.identity),
      x = randomScalar(rnd);
    const request = joinTemplate(
      {
        referee,
        tableAddress: t.address,
        creator: t.creator,
        deckKey: G.multiply(x),
        pok: makeJoinPok(x, t.address, npub, session, rnd),
        relays,
        session,
        sessionSig: signSession(p.sessionSk, t.address, npub, rnd),
        rulesHash: rulesHash({}),
        version: game.version,
      },
      now(),
    );
    request.tags.push(['deal', commitment.id, dealerHex(rnd(32))]);
    const join = finalizeEvent(request, p.identity, rnd);
    await send(join, null);
    joins.push(join);
  }
  const root = finalizeEvent(
    rootTemplate({ table: t, joins: joins.map(parseJoin), rules: {}, relays }, now()),
    owner,
    rnd,
  );
  const setup = dealerSetup({ modules, table, joins, root }, commitment);
  const receipts = [await send(root, 7466)];
  const intents = [];
  for (const player of people) {
    const reader = new DealerReader(setup, player);
    for (const ev of receipts) reader.feed(ev);
    const n = reader.view.state.private[player.seat];
    assert.ok(Number.isInteger(n));
    assert.equal(reader.view.state.private[1 - player.seat], null);
    const decision = reader.intent({ action: { type: 'ack', n } }, now(), rnd);
    intents.push(decision);
    receipts.push(await send(decision, 7466));
  }
  for (const p of [null, ...people]) {
    const reader = new DealerReader(setup, p);
    reader.feed(receipts[2]);
    assert.ok(reader.gap);
    reader.feed(receipts[0]);
    reader.feed(receipts[1]);
    reader.feed(receipts[2]);
    assert.equal(reader.view.audit, 'pass');
    assert.equal(reader.view.phase, 'done');
  }
  return { intents, receipts, setup };
}
test('private draws, out-of-order history, duplicate recovery and a false reveal', async (t) => {
  const sk = rnd(32),
    db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const server = dealerService(modules, db, sk, url);
  const { intents, receipts, setup } = await match(sk, async (e) => server.accept(e));
  const restored = dealerService(modules, db, sk, url);
  assert.deepEqual(restored.accept(intents[0]), receipts[1]);
  const last = receipts[2];
  const falseReveal = finalizeEvent(
    {
      kind: last.kind,
      created_at: last.created_at,
      tags: last.tags,
      content: last.content.replace(JSON.parse(last.content).reveal, '00'.repeat(32)),
    },
    sk,
    rnd,
  );
  const reader = new DealerReader(setup, null);
  reader.feed(receipts[0]);
  reader.feed(receipts[1]);
  assert.throws(() => reader.feed(falseReveal));
});
test('hook listens only on an ephemeral loopback port', async (t) => {
  const db = new DatabaseSync(':memory:');
  const service = await admission(modules, db, rnd(32), 'ws://127.0.0.1:8080', 0, url);
  t.after(() => {
    service.close();
    db.close();
  });
  assert.ok(service.port > 0);
});
test('Rust relay admission, private decisions and signed deliveries', {
  skip: !process.env.NRR_BIN,
  timeout: 60000,
}, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'nostr-referee-'));
  const db = new DatabaseSync(':memory:'),
    sk = rnd(32);
  const relay = 'ws://127.0.0.1:18867';
  const service = await admission(modules, db, sk, relay, 0, url);
  const path = join(dir, 'config.toml');
  writeFileSync(
    path,
    readFileSync(new URL('../relay/official.toml', import.meta.url), 'utf8')
      .replace('0.0.0.0', '127.0.0.1')
      .replace('8080', '18867')
      .replace('50051', String(service.port)),
  );
  const child = spawn(process.env.NRR_BIN, ['--config', path, '--db', dir], {
    stdio: 'inherit',
    env: { ...process.env, RUST_LOG: 'warn' },
  });
  const pool = new RelayPool([relay], { WebSocket });
  t.after(async () => {
    pool.close();
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
    service.close();
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  for (let i = 0; i < 100; i++) {
    try {
      await fetch('http://127.0.0.1:18867/');
      break;
    } catch {
      await delay(100);
    }
  }
  const proofs = [];
  pool.subscribe(
    [{ kinds: [7464, 7466], authors: [getPublicKey(sk)] }],
    (ev) => proofs.push(ev),
    () => {},
  );
  const forged = finalizeEvent({ kind: 7466, created_at: now(), tags: [], content: '{}' }, rnd(32), rnd);
  assert.equal((await pool.publish(forged))[0].ok, false);
  await match(sk, async (event, kind) => {
    const [ack] = await pool.publish(event);
    assert.equal(ack.ok, true);
    if (!kind) return null;
    for (let i = 0; !proofs.length && i < 200; i++) await delay(30);
    const signed = proofs.shift();
    assert.equal(signed?.kind, kind);
    return signed;
  });
});
