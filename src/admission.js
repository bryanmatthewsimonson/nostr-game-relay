import { fileURLToPath } from 'node:url';
import {
  DEAL_COMMIT,
  DEAL_INTENT,
  DEAL_RECEIPT,
  eventBytes,
  getPublicKey,
  KIND,
  MAX_EVENT_BYTES,
  verifyEvent,
} from './protocol.js';
import { RelayPool } from './pool.js';
import * as grpc from '@grpc/grpc-js';
import { loadSync } from '@grpc/proto-loader';
import { dealerService } from './authority.js';
const schema = loadSync(fileURLToPath(new URL('./admit.proto', import.meta.url)), {
  keepCase: true,
  longs: Number,
  defaults: true,
});
export const authorization = schema['nauthz.Authorization'];
export async function admission(modules, db, secret, internalRelay, port, externalUrl) {
  if (!/^ws:\/\/127\.0\.0\.1:\d+$/.test(internalRelay)) throw Error('Expected a local Nostr relay');
  const key = getPublicKey(secret);
  const dealer = dealerService(modules, db, secret, externalUrl);
  dealer.expire();
  db.exec('CREATE TABLE IF NOT EXISTS delivered (id TEXT PRIMARY KEY) STRICT');
  const dealerPending = db.prepare(
    'SELECT id,body,receipt FROM dealer_log WHERE receipt IS NOT NULL AND id NOT IN (SELECT id FROM delivered) ORDER BY rowid LIMIT 1',
  );
  const done = db.prepare('INSERT OR IGNORE INTO delivered VALUES(?)');
  const server = new grpc.Server();
  let closed = false,
    running = false;
  const pool = new RelayPool([internalRelay], { WebSocket });
  async function flush() {
    if (running || closed) return;
    running = true;
    try {
      while (!closed) {
        const row = dealerPending.get();
        if (!row) break;
        for (const raw of [row.body, row.receipt]) {
          if (raw === null) continue;
          const event = JSON.parse(String(raw));
          const [reply] = await pool.publish(event);
          if (closed || !reply?.ok) return;
        }
        done.run(String(row.id));
      }
    } catch {
      if (!closed) console.error('Receipt delivery interrupted. Retrying from disk.');
    } finally {
      running = false;
    }
  }
  const handler = (call, callback) => {
    try {
      const w = call.request.event;
      const event = {
        ...w,
        id: w.id.toString('hex'),
        pubkey: w.pubkey.toString('hex'),
        sig: w.sig.toString('hex'),
        tags: w.tags.map((t) => t.values),
      };
      if (eventBytes(event) > MAX_EVENT_BYTES || !verifyEvent(event)) throw Error('Bad event');
      if (event.kind === DEAL_COMMIT || event.kind === DEAL_RECEIPT) {
        if (event.pubkey !== key) throw Error('Unexpected signer');
      } else if (event.kind !== KIND.backup) {
        const isDealer =
          event.kind === DEAL_INTENT || event.tags.some((t) => t[0] === 'proto' && t[1] === '1d');
        if (!isDealer) throw Error('Unsupported event');
        const receipt = dealer.accept(event);
        if (receipt) setImmediate(flush);
      }
      callback(null, { decision: 1, message: '' });
    } catch {
      callback(null, { decision: 2, message: 'The referee did not accept this event.' });
    }
  };
  server.addService(authorization, { EventAdmit: handler });
  const bound = await new Promise((resolve, reject) =>
    server.bindAsync(`127.0.0.1:${port}`, grpc.ServerCredentials.createInsecure(), (err, p) =>
      err ? reject(err) : resolve(p),
    ),
  ).catch((e) => {
    pool.close();
    server.forceShutdown();
    throw e;
  });
  const timer = setInterval(() => {
    try {
      dealer.expire();
      void flush();
    } catch {
      console.error('Dealer deadline processing failed. Retrying.');
    }
  }, 1000);
  void flush();
  return {
    port: bound,
    close() {
      closed = true;
      clearInterval(timer);
      pool.close();
      server.forceShutdown();
    },
  };
}
