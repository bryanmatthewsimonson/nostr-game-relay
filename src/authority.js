import { randomBytes } from 'node:crypto';
import { dealerMachine, dealerSetup } from './machine.js';
import {
  checkDealer as check,
  commitment,
  DEAL_INTENT,
  dealerHex,
  dealerSecret,
  dealSeed,
  finalizeEvent,
  getPublicKey,
  KIND,
  parseJoin,
  parseRoot,
  parseTable,
  readCommit,
  sameReferee,
  verifyEvent,
  verifyJoin,
} from './protocol.js';
export function dealerService(MODULES, db, sk, url, now = Date.now) {
  const key = getPublicKey(sk);
  db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
 CREATE TABLE IF NOT EXISTS dealer_seeds(address TEXT PRIMARY KEY, seed TEXT NOT NULL) STRICT;
 CREATE TABLE IF NOT EXISTS dealer_log(id TEXT PRIMARY KEY,body TEXT,receipt TEXT,game TEXT,ordinal INTEGER,UNIQUE(game,ordinal)) STRICT;`);
  const rooms = new Map(),
    joins = new Map(),
    games = new Map();
  const journal = db.prepare('INSERT INTO dealer_log VALUES (?,?,?,?,?)');
  const seedFor = db.prepare('SELECT seed FROM dealer_seeds WHERE address=?');
  const tail = db.prepare('SELECT coalesce(max(rowid),0) AS n FROM dealer_log');
  const find = db.prepare('SELECT receipt FROM dealer_log WHERE id=?');
  const journalRows = db.prepare(
    'SELECT rowid,id,body,receipt,game,ordinal FROM dealer_log ORDER BY rowid',
  );
  let count = 0;
  let dirty = false;
  function receive(event, game, saved) {
    const restoring = saved !== undefined;
    let receipt = null;
    let ordinal = null;
    if (event) check(verifyEvent(event));
    if (event?.kind === KIND.table) {
      const t = parseTable(event),
        ref = t.referee;
      check(
        ref?.dealer &&
          ref.key === key &&
          (url ? ref.url === url : ref.url.startsWith('wss://')) &&
          MODULES.get(t.game)?.version === t.version &&
          t.relays.length === 2,
      );
      const existing = rooms.get(t.address);
      if (existing) {
        const before = parseTable(existing.table);
        check(
          sameReferee(before.referee, ref) &&
            before.game === t.game &&
            JSON.stringify(before.relays) === JSON.stringify(t.relays) &&
            JSON.stringify(before.rules) === JSON.stringify(t.rules),
        );
        if (existing.root)
          check(
            t.status === 'started' &&
              JSON.stringify({ ...before, status: t.status }) === JSON.stringify(t),
          );
        else check(before.status === 'open' && t.status !== 'started');
        dirty = true;
        existing.table = event;
      } else {
        check(t.status === 'open');
        const seed = restoring ? dealerSecret(String(seedFor.get(t.address)?.seed)) : randomBytes(32);
        if (!restoring)
          db.prepare('INSERT INTO dealer_seeds VALUES(?,?)').run(t.address, dealerHex(seed));
        const template = commitment(t, seed, Math.floor(now() / 1000));
        receipt = saved ?? finalizeEvent(template, sk, randomBytes);
        readCommit(t, receipt);
        check(receipt.content === template.content);
        dirty = true;
        rooms.set(t.address, { seed, table: event, commit: receipt, root: null });
      }
    } else if (event?.kind === KIND.join) {
      const j = parseJoin(event),
        room = rooms.get(j.tableAddress);
      check(room && !room.root && verifyJoin(j));
      const table = parseTable(room.table);
      check(
        table.status === 'open' &&
          sameReferee(table.referee, j.referee) &&
          JSON.stringify(table.relays) === JSON.stringify(j.relays),
      );
      dealSeed(event, room.commit.id);
      dirty = true;
      joins.set(event.id, event);
    } else {
      let machine;
      const opening = event?.kind === KIND.root;
      if (opening && event) {
        const root = parseRoot(event),
          room = rooms.get(root.tableAddress);
        check(room && !room.root && parseTable(room.table).status === 'open');
        const seats = root.joinIds.map((id) => {
          const join = joins.get(id);
          check(join);
          return join;
        });
        const setup = dealerSetup(
          { root: event, table: room.table, joins: seats, modules: MODULES },
          room.commit,
        );
        game = event.id;
        machine = dealerMachine(setup, room.seed);
        dirty = true;
        games.set(game, machine);
        room.root = game;
      } else {
        if (event) {
          check(event.kind === DEAL_INTENT);
          game = event.tags[0]?.[1] ?? null;
        }
        check(game);
        machine = games.get(game);
      }
      check(machine);
      if (restoring) {
        check(saved);
        check((JSON.parse(saved.content).intent?.id ?? null) === (opening ? null : (event?.id ?? null)));
        machine.replay(saved);
        receipt = saved;
      } else receipt = machine.issue(opening ? null : event, now(), sk, randomBytes);
      dirty = true;
      ordinal = Number(receipt.tags[1]?.[1]);
    }
    if (restoring) check(receipt === saved);
    else {
      const id = event?.id ?? receipt?.id;
      check(id);
      journal.run(
        id,
        event ? JSON.stringify(event) : null,
        receipt ? JSON.stringify(receipt) : null,
        game,
        ordinal,
      );
    }
    return receipt;
  }
  function restore() {
    dirty = true;
    rooms.clear();
    joins.clear();
    games.clear();
    count = 0;
    for (const row of journalRows.iterate()) {
      const input = row.body ? JSON.parse(String(row.body)) : null;
      const proof = row.receipt ? JSON.parse(String(row.receipt)) : null;
      check(row.rowid === ++count && row.id === (input?.id ?? proof?.id));
      receive(input, row.game ? String(row.game) : null, proof);
    }
    dirty = false;
  }
  restore();
  function write(ev, game) {
    db.exec('BEGIN IMMEDIATE');
    try {
      check(!dirty && count === tail.get()?.n);
      const result = receive(ev, game);
      db.exec('COMMIT');
      count++;
      dirty = false;
      return result;
    } catch (err) {
      db.exec('ROLLBACK');
      if (dirty || count !== tail.get()?.n) restore();
      throw err;
    }
  }
  return {
    accept(ev) {
      check(verifyEvent(ev));
      const old = find.get(ev.id);
      if (old) return old.receipt ? JSON.parse(String(old.receipt)) : null;
      return write(ev, null);
    },
    expire() {
      for (const [game, machine] of games) {
        const due = machine.deadline;
        if (due !== null && now() >= due) write(null, game);
      }
    },
  };
}
