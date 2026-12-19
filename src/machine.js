import { canonicalJson } from './kit.js';
import {
  checkDealer as check,
  DEAL_INTENT,
  DEAL_RECEIPT,
  dealerBox,
  dealerHash,
  dealerHex,
  dealerIntent,
  dealerSecret,
  dealSeed,
  eventBytes,
  finalizeEvent,
  getConversationKey,
  getPublicKey,
  MAX_EVENT_BYTES,
  nip44Decrypt,
  nip44Encrypt,
  parseJoin,
  parseRoot,
  parseTable,
  readCommit,
  sha256Hex,
  validateRoot,
  verifyEvent,
} from './protocol.js';
import { dealEngine } from './dealer-engine.js';
function difference(base, seat, path = [], out = []) {
  if (base === seat) return out;
  if (Array.isArray(base) && Array.isArray(seat) && seat.length >= base.length) {
    for (let i = 0; i < seat.length; i++) difference(base[i], seat[i], [...path, String(i)], out);
    return out;
  }
  if (
    base &&
    seat &&
    typeof base === 'object' &&
    typeof seat === 'object' &&
    Array.isArray(base) === Array.isArray(seat) &&
    Object.keys(base).length === Object.keys(seat).length &&
    Object.keys(seat).every((k) => Object.hasOwn(base, k))
  ) {
    for (const [k, v] of Object.entries(seat)) difference(Reflect.get(base, k), v, [...path, k], out);
  } else out.push([path, seat]);
  return out;
}
function restoreSeat(base, diff) {
  let obj = JSON.parse(JSON.stringify(base));
  for (const [path, value] of diff) {
    if (!path.length) {
      obj = value;
      continue;
    }
    let parent = obj;
    for (const [i, k] of path.entries()) {
      check(
        parent &&
          typeof parent === 'object' &&
          (Object.hasOwn(parent, k) ||
            (Array.isArray(parent) && i === path.length - 1 && k === String(parent.length))) &&
          !['__proto__', 'prototype', 'constructor'].includes(k),
      );
      if (i === path.length - 1) parent[k] = value;
      else parent = parent[k];
    }
  }
  return obj;
}
export function dealerSetup(input, commit) {
  const root = parseRoot(input.root),
    table = parseTable(input.table);
  const ref = root.referee;
  const module = input.modules.get(root.game);
  check(ref?.dealer && module);
  const joins = new Map(input.joins.map((j) => [j.id, parseJoin(j)]));
  check(!validateRoot(root, table, joins, input.modules).length);
  const { box, hash } = readCommit(table, commit);
  const entropy = root.joinIds.map((id) => {
    const join = input.joins.find((j) => j.id === id);
    check(join);
    return dealSeed(join, commit.id);
  });
  return { root, ref, module, box, hash, entropy, commit };
}
function tags(root, seq, prev) {
  return [
    ['e', root],
    ['index', String(seq)],
    ['prev', prev],
    ['proto', '1d'],
  ];
}
function envelope(setup, ev) {
  const { root, ref } = setup;
  check(
    ev.kind === DEAL_RECEIPT &&
      ev.pubkey === ref.key &&
      verifyEvent(ev) &&
      eventBytes(ev) <= MAX_EVENT_BYTES,
  );
  const frame = JSON.parse(ev.content);
  check(
    Number.isSafeInteger(frame.seq) &&
      frame.seq >= 0 &&
      Number.isSafeInteger(frame.ms) &&
      frame.ms >= 0 &&
      ev.created_at === Math.floor(frame.ms / 1000) &&
      canonicalJson(ev.tags) === canonicalJson(tags(root.id, frame.seq, frame.prev)),
  );
  return { frame, ev };
}
function checkNext(setup, last, f) {
  check(
    f.seq === (last ? last.frame.seq + 1 : 0) &&
      f.prev === (last?.ev.id ?? setup.root.id) &&
      (last ? f.commit === null : canonicalJson(f.commit) === canonicalJson(setup.commit)),
  );
  check(!last?.frame.outcome && !last?.frame.stop && f.ms >= (last?.frame.ms ?? 0));
  if (last) {
    const expired = f.ms >= last.frame.ms + setup.root.deadline * 1000;
    check(expired === (f.intent === null) && expired === (f.stop?.reason === 'timeout'));
    if (f.intent) {
      check(
        verifyEvent(f.intent) &&
          f.intent.kind === DEAL_INTENT &&
          canonicalJson(f.intent.tags) ===
            canonicalJson([
              ['e', setup.root.id],
              ['prev', last.ev.id],
            ]) &&
          setup.root.seats.some((s) => s.session === f.intent?.pubkey),
      );
    }
  } else check(f.intent === null);
}
export function dealerMachine(setup, seed) {
  const { module, root, box, hash, entropy } = setup;
  const key = dealerBox(seed);
  check(getPublicKey(key) === box && sha256Hex(seed) === hash);
  const keys = root.seats.map((s) => getConversationKey(key, s.session));
  const engine = dealEngine(module, root, seed, entropy);
  let round, last;
  function build(intent, ms) {
    const prev = last?.ev.id ?? root.id,
      seq = last ? last.frame.seq + 1 : 0;
    let next;
    if (!last || !round) {
      check(!intent);
      next = engine.opening();
    } else if (intent) {
      const seat = root.seats.findIndex((s) => s.session === intent.pubkey);
      const ck = keys[seat];
      check(
        ck &&
          intent.kind === DEAL_INTENT &&
          verifyEvent(intent) &&
          ms < last.frame.ms + root.deadline * 1000,
      );
      const [game, head, decision] = JSON.parse(nip44Decrypt(intent.content, ck));
      check(
        game === root.id &&
          head === prev &&
          decision &&
          typeof decision === 'object' &&
          Object.keys(decision).length === 1 &&
          (Object.hasOwn(decision, 'action') || decision.resign === true),
      );
      next = engine.step(round, seat, seq, decision);
    } else {
      const p = module.pending(round.state);
      check(p.type === 'player' && ms >= last.frame.ms + root.deadline * 1000);
      next = engine.step(round, p.seat, seq, { timeout: true });
    }
    const visible = module.view(next.state, null);
    const secrets = keys.map((ck, seat) => {
      const diff = difference(visible, module.view(next.state, seat));
      const plain = canonicalJson([root.id, prev, seq, seat, diff]);
      const nonce = dealerSecret(dealerHash(['bg-dealer-v1/nonce', dealerHex(seed), plain]));
      return nip44Encrypt(plain, ck, nonce);
    });
    const frame = {
      seq,
      prev,
      ms,
      intent,
      commit: last ? null : setup.commit,
      changes: difference(round ? module.view(round.state, null) : null, visible),
      secrets,
      events: next.events,
      outcome: next.outcome,
      stop: next.stop,
      reveal: next.outcome || next.stop ? dealerHex(seed) : null,
    };
    checkNext(setup, last, frame);
    return { next, frame };
  }
  return {
    get deadline() {
      return last && !last.frame.outcome && !last.frame.stop
        ? last.frame.ms + root.deadline * 1000
        : null;
    },
    get head() {
      return last?.ev.id;
    },
    issue(intent, ms, authority, rnd) {
      const { next, frame } = build(intent, ms);
      const ev = finalizeEvent(
        {
          kind: DEAL_RECEIPT,
          tags: tags(root.id, frame.seq, frame.prev),
          created_at: Math.floor(ms / 1000),
          content: canonicalJson(frame),
        },
        authority,
        rnd,
      );
      check(ev.pubkey === setup.ref.key && eventBytes(ev) <= MAX_EVENT_BYTES);
      last = { ev, frame };
      round = next;
      return ev;
    },
    replay(ev) {
      const pair = envelope(setup, ev);
      const { next, frame } = build(pair.frame.intent, pair.frame.ms);
      check(canonicalJson(frame) === ev.content);
      last = pair;
      round = next;
    },
  };
}
export class DealerReader {
  #slots = new Map();
  #setup;
  #me;
  #ck;
  #size = 0;
  #public = null;
  #events = [];
  #view = null;
  constructor(setup, me) {
    this.#setup = setup;
    this.#me = me;
    if (me) check(getPublicKey(me.sessionSk) === setup.root.seats[me.seat]?.session);
    this.#ck = me ? getConversationKey(me.sessionSk, setup.box) : null;
  }
  get view() {
    return this.#view;
  }
  get gap() {
    return this.#size !== this.#slots.size;
  }
  get latest() {
    return this.#slots.get(this.#size - 1)?.ev;
  }
  at(seq) {
    return this.#slots.get(seq)?.ev;
  }
  intent(decision, time, rnd) {
    check(this.#me && this.latest && !this.gap && this.#view?.phase === 'play');
    return dealerIntent(
      this.#setup.root,
      this.latest.id,
      this.#setup.box,
      this.#me.sessionSk,
      decision,
      time,
      rnd,
    );
  }
  feed(ev) {
    const setup = this.#setup;
    if (!verifyEvent(ev) || ev.pubkey !== setup.ref.key) return;
    const pair = envelope(setup, ev);
    const prior = this.#slots.get(pair.frame.seq);
    if (prior) {
      check(prior.ev.id === ev.id);
      return;
    }
    this.#slots.set(pair.frame.seq, pair);
    while (this.#slots.has(this.#size)) {
      const next = this.#slots.get(this.#size);
      check(next);
      const f = next.frame;
      checkNext(setup, this.#slots.get(this.#size - 1), f);
      check(Boolean(f.outcome || f.stop) === (f.reveal !== null));
      if (f.reveal !== null) {
        const replay = dealerMachine(setup, dealerSecret(f.reveal));
        for (let i = 0; i <= this.#size; i++) {
          const row = this.#slots.get(i);
          check(row);
          replay.replay(row.ev);
        }
      }
      this.#public = restoreSeat(this.#public, f.changes);
      this.#events = [...this.#events, ...f.events].slice(-300);
      this.#size++;
    }
    const last = this.#slots.get(this.#size - 1);
    if (!last || last.ev.id === this.#view?.head.id) return;
    const { root, module } = setup,
      f = last.frame;
    let state = this.#public;
    if (this.#me && this.#ck) {
      const cipher = f.secrets[this.#me.seat];
      check(cipher);
      const [game, prev, seq, seat, diff] = JSON.parse(nip44Decrypt(cipher, this.#ck));
      check(game === root.id && prev === f.prev && seq === f.seq && seat === this.#me.seat);
      state = restoreSeat(state, diff);
    }
    const forfeits = f.stop ? [f.stop.seat] : [];
    const ended = f.outcome !== null || f.stop !== null;
    const pending = ended ? { type: 'over' } : module.pending(state);
    check(ended || pending.type === 'player');
    this.#view = {
      phase: ended ? (f.outcome ? 'done' : 'cancelled') : 'play',
      rootId: root.id,
      seats: root.seats.length,
      shuffleSteps: 0,
      shuffleProgress: null,
      shuffleOrder: root.shuffleOrder,
      shuffleRivals: false,
      mySeat: this.#me?.seat ?? null,
      head: { seq: f.seq, id: last.ev.id },
      state,
      pending,
      pendingSince: Math.floor(f.ms / 1000),
      deadline: root.deadline,
      outcome: f.outcome
        ? { ...f.outcome, scores: [...f.outcome.scores], places: [...f.outcome.places] }
        : null,
      forfeits,
      resigned: f.stop?.reason === 'resign' ? forfeits : [],
      resignOverridden: [],
      resignId: f.stop?.reason === 'resign' ? (f.intent?.id ?? null) : null,
      equivocators: [],
      audit: f.stop ? { fail: forfeits, reason: f.stop.reason } : ended ? 'pass' : 'pending',
      logHash: last.ev.id,
      resultLogHash: last.ev.id,
      attested: [],
      events: this.#events,
    };
  }
}
