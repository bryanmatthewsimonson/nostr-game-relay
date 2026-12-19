import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { admission } from './admission.js';
import { getPublicKey } from './protocol.js';

// Only the operator selects modules. No event can load executable code.
const { GAME_MODULE, RELAY_URL, GAME_DATA } = process.env;
if (!GAME_MODULE || !GAME_DATA || !/^wss:\/\/[^@\s]+$/.test(RELAY_URL ?? ''))
  throw Error('Set GAME_MODULE, GAME_DATA and the external wss RELAY_URL');
const { default: game } = await import(pathToFileURL(resolve(GAME_MODULE)).href);
if (!game?.id || !game?.version) throw Error('Expected a default export with an id and version');
process.umask(0o077);
mkdirSync(GAME_DATA, { recursive: true, mode: 0o700 });
const keyPath = resolve(GAME_DATA, 'authority.key'),
  journal = resolve(GAME_DATA, 'receipts.sqlite');
if (existsSync(keyPath) !== existsSync(journal)) throw Error('Restore the complete authority volume');
if (!existsSync(keyPath)) writeFileSync(keyPath, randomBytes(32), { flag: 'wx', mode: 0o600 });
const secret = readFileSync(keyPath);
const db = new DatabaseSync(journal);
const hook = await admission(
  new Map([[game.id, game]]),
  db,
  secret,
  'ws://127.0.0.1:8080',
  50051,
  RELAY_URL,
);
console.log('Authority public key', getPublicKey(secret));
let stopping = false;
function close() {
  if (stopping) return;
  stopping = true;
  hook.close();
  db.close();
  secret.fill(0);
}
process.on('SIGINT', close);
process.on('SIGTERM', close);
