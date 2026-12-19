import {
  decodePoint,
  decodePok,
  encodePoint,
  encodePok,
  jointKey,
  provePok,
  verifyPok,
} from './proof.js';
import { canonicalJson } from './kit.js';
import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ProtocolError } from './errors.js';
import { DEADLINES, KIND, MAX_EVENT_BYTES, PROTO } from './kinds.js';
import { eventBytes, isHex64, verifyEvent } from './nostr.js';
import { many, named, one, requireProto } from './tags.js';
export function sameReferee(a, b) {
  return (
    a?.dealer === b?.dealer && a?.key === b?.key && a?.url === b?.url && a?.deadline === b?.deadline
  );
}
function agreement(ref) {
  return ref
    ? [
        ['proto', ref.dealer ? '1d' : '1r'],
        [
          'referee',
          ref.key,
          ref.url,
          String(ref.deadline),
          ...(ref.dealer ? ['dealer-v1', 'pause'] : ['order-v1', 'peer-vote-v1']),
        ],
      ]
    : [['proto', PROTO]];
}
function authority(tags, deadline, relays) {
  const refs = named(tags, 'referee');
  if (refs.length === 0) {
    requireProto(tags);
    return {};
  }
  const [, key, url, d, version, fallback] = refs[0] ?? [];
  const dealer = one(tags, 'proto') === '1d';
  if (
    (!dealer && one(tags, 'proto') !== '1r') ||
    refs.length !== 1 ||
    refs[0]?.length !== 6 ||
    !isHex64(key) ||
    !isRelayUrl(url) ||
    (!url.startsWith('wss://') && !/^ws:\/\/(?:localhost|127\.0\.0\.1)(?::[0-9]+)?(?:\/|$)/.test(url)) ||
    version !== (dealer ? 'dealer-v1' : 'order-v1') ||
    fallback !== (dealer ? 'pause' : 'peer-vote-v1') ||
    d === undefined
  )
    return badTag('invalid referee agreement');
  const seconds = deadlineOf(d);
  if ((deadline !== undefined && deadline !== seconds) || (relays && !relays.includes(url)))
    return badTag('referee differs from table clock or relays');
  return { referee: { key, url, deadline: seconds, ...(dealer ? { dealer: true } : {}) } };
}
const TABLE_ID = /^[A-Za-z0-9._-]{1,64}$/;
const ADDRESS = /^37450:([0-9a-f]{64}):([A-Za-z0-9._-]{1,64})$/;
const DECIMAL = /^(0|[1-9][0-9]*)$/;
const MAX_SEATS = 64;
const RELAY =
  /^wss?:\/\/(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.][A-Za-z0-9.-]*)(?::([0-9]{1,5}))?([/?#][\x21-\x7e]*)?$/;
const IPV4_LIKE = /^[0-9.]+$/;
const MAX_RELAY_LENGTH = 256;
const MAX_NAME_LENGTH = 64;
const STATUSES = ['open', 'started', 'cancelled'];
export function isRelayUrl(s) {
  if (typeof s !== 'string' || s.length > MAX_RELAY_LENGTH) return false;
  const m = RELAY.exec(s);
  if (m === null) return false;
  const host = m[1];
  if (host.startsWith('[')) {
    if (!host.includes(':')) return false;
  } else if (IPV4_LIKE.test(host)) {
    const parts = host.split('.');
    if (parts.length !== 4 || parts.some((p) => !/^[0-9]{1,3}$/.test(p) || Number(p) > 255))
      return false;
  }
  return m[2] === undefined || Number(m[2]) <= 65535;
}
export function tableAddress(creator, tableId) {
  return `${KIND.table}:${creator}:${tableId}`;
}
export const badTag = (message) => {
  throw new ProtocolError('bad-tag', message);
};
export const badContent = (message) => {
  throw new ProtocolError('bad-content', message);
};
export function decimal(s, name) {
  const n = Number(s);
  if (!DECIMAL.test(s) || !Number.isSafeInteger(n)) badTag(`"${name}" must be a decimal integer`);
  return n;
}
function deadlineOf(s) {
  const n = decimal(s, 'deadline');
  if (!DEADLINES.includes(n)) badTag(`deadline ${n} is not one of ${DEADLINES.join(', ')}`);
  return n;
}
function shortText(s, name) {
  if (s.length === 0 || s.length > MAX_NAME_LENGTH)
    badTag(`"${name}" must have 1 to ${MAX_NAME_LENGTH} characters`);
  return s;
}
function addressOf(s) {
  const m = ADDRESS.exec(s);
  if (m === null) return badTag('"a" must be a table address 37450:<creator hex>:<table id>');
  return { creator: m[1], tableId: m[2] };
}
function relayTags(tags) {
  const relays = many(tags, 'relay');
  if (relays.length === 0) badTag('expected at least one "relay" tag');
  for (const r of relays)
    if (!isRelayUrl(r)) badTag(`"relay" ${JSON.stringify(r)} is not a ws:// or wss:// URL`);
  if (new Set(relays).size !== relays.length) badTag('a "relay" URL is listed twice');
  return relays;
}
export function canonicalContent(content) {
  let value;
  try {
    value = JSON.parse(content);
  } catch {
    return badContent('content is not JSON');
  }
  let canonical;
  try {
    canonical = canonicalJson(value);
  } catch {
    return badContent('content is not canonical JSON');
  }
  if (canonical !== content) badContent('content is not canonical JSON');
  return value;
}
export function record(v, path, keys) {
  if (typeof v !== 'object' || v === null || Array.isArray(v))
    return badContent(`${path}: expected an object`);
  const own = Object.keys(v).sort();
  const want = [...keys].sort();
  if (own.length !== want.length || own.some((k, i) => k !== want[i])) {
    badContent(`${path}: expected exactly the keys ${want.join(', ')}`);
  }
  return v;
}
export function list(v, path) {
  if (!Array.isArray(v)) return badContent(`${path}: expected an array`);
  return v;
}
export function hex64(v, path) {
  if (!isHex64(v)) return badContent(`${path}: expected 64 lowercase hex characters`);
  return v;
}
function point(v, path) {
  try {
    if (typeof v !== 'string') throw new TypeError('not a string');
    return decodePoint(v);
  } catch {
    return badContent(`${path}: expected a base64url curve point`);
  }
}
function pokOf(v, path) {
  try {
    return decodePok(v);
  } catch {
    return badContent(`${path}: expected {c, s} base64url scalars`);
  }
}
function relayList(v, path) {
  const relays = list(v, path);
  if (relays.length === 0) badContent(`${path}: expected at least one relay`);
  for (const r of relays)
    if (!isRelayUrl(r)) badContent(`${path}: ${JSON.stringify(r)} is not a ws:// or wss:// URL`);
  if (new Set(relays).size !== relays.length) badContent(`${path}: a relay URL is listed twice`);
  return relays;
}
export function isProtocolError(e) {
  try {
    return e instanceof ProtocolError;
  } catch {
    return false;
  }
}
export function reason(e) {
  try {
    if (e instanceof Error && typeof e.message === 'string') return e.message;
  } catch {}
  return 'invalid value';
}
export function parseEvent(ev, kind, body) {
  try {
    let size;
    try {
      size = eventBytes(ev);
    } catch {
      throw new ProtocolError('invalid-event', 'not a serializable NOSTR event');
    }
    if (size > MAX_EVENT_BYTES)
      throw new ProtocolError('too-large', `event is ${size} bytes, over ${MAX_EVENT_BYTES}`);
    if (!verifyEvent(ev))
      throw new ProtocolError('invalid-event', 'not a valid NIP-01 event (shape, id or signature)');
    if (ev.kind !== kind) throw new ProtocolError('wrong-kind', `expected kind ${kind}, got ${ev.kind}`);
    if (kind !== KIND.table && kind !== KIND.join && kind !== KIND.root) requireProto(ev.tags);
    return body(ev);
  } catch (e) {
    if (isProtocolError(e)) throw e;
    throw new ProtocolError('malformed', reason(e));
  }
}
export function tableTemplate(spec, createdAt) {
  return {
    kind: KIND.table,
    created_at: createdAt,
    tags: [
      ['d', spec.tableId],
      ['game', spec.game],
      ['v', spec.version],
      ['seats', String(spec.seats)],
      ['deadline', String(spec.deadline)],
      ...spec.invited.map((p) => ['p', p]),
      ['open', String(spec.open)],
      ...spec.relays.map((r) => ['relay', r]),
      ['status', spec.status],
      ...agreement(spec.referee),
    ],
    content: canonicalJson({ rules: spec.rules }),
  };
}
export function parseTable(ev) {
  return parseEvent(ev, KIND.table, (e) => {
    const tags = e.tags;
    const tableId = one(tags, 'd');
    if (!TABLE_ID.test(tableId)) badTag('"d" must be 1 to 64 characters of [A-Za-z0-9._-]');
    const game = shortText(one(tags, 'game'), 'game');
    const version = shortText(one(tags, 'v'), 'v');
    const seats = decimal(one(tags, 'seats'), 'seats');
    if (seats < 2) badTag('a table needs at least 2 seats');
    if (seats > MAX_SEATS) badTag(`a table has at most ${MAX_SEATS} seats`);
    const deadline = deadlineOf(one(tags, 'deadline'));
    const invited = many(tags, 'p');
    const seen = new Set();
    for (const p of invited) {
      if (!isHex64(p)) badTag('"p" must be 64 lowercase hex characters');
      if (p === e.pubkey) badTag('the creator cannot invite itself');
      if (seen.has(p)) badTag('a pubkey is invited twice');
      seen.add(p);
    }
    const open = decimal(one(tags, 'open'), 'open');
    if (invited.length + open !== seats - 1) badTag('invited plus open seats must equal seats minus 1');
    const relays = relayTags(tags);
    const status = one(tags, 'status');
    if (!STATUSES.includes(status)) badTag(`"status" must be one of ${STATUSES.join(', ')}`);
    const content = record(canonicalContent(e.content), 'content', ['rules']);
    return {
      ...authority(tags, deadline, relays),
      tableId,
      game,
      version,
      seats,
      deadline,
      invited,
      open,
      relays,
      status: status,
      rules: content.rules,
      creator: e.pubkey,
      address: tableAddress(e.pubkey, tableId),
    };
  });
}
export function makeJoinPok(x, tableAddress, npub, session, rnd) {
  return provePok(x, [tableAddress, npub, session], rnd);
}
const SESSION_TAG = 'bored-games/v1/session';
const HEX128 = /^[0-9a-f]{128}$/;
export function sessionMessage(tableAddress, npub) {
  return sha256(utf8ToBytes(`${SESSION_TAG}\n${tableAddress}\n${npub}`));
}
export function signSession(sessionSk, tableAddress, npub, rnd) {
  const aux = rnd(32);
  if (aux.length !== 32) throw new RangeError('random source returned the wrong number of bytes');
  return bytesToHex(schnorr.sign(sessionMessage(tableAddress, npub), sessionSk, aux));
}
function verifySession(sig, session, tableAddress, npub) {
  try {
    return schnorr.verify(hexToBytes(sig), sessionMessage(tableAddress, npub), hexToBytes(session));
  } catch {
    return false;
  }
}
export function joinTemplate(spec, createdAt) {
  return {
    kind: KIND.join,
    created_at: createdAt,
    tags: [
      ['a', spec.tableAddress],
      ['p', spec.creator],
      ['rules-hash', spec.rulesHash],
      ['v', spec.version],
      ...agreement(spec.referee),
    ],
    content: canonicalJson({
      deckKey: encodePoint(spec.deckKey),
      pok: encodePok(spec.pok),
      relays: spec.relays,
      session: spec.session,
      sessionSig: spec.sessionSig,
    }),
  };
}
export function parseJoin(ev) {
  return parseEvent(ev, KIND.join, (e) => {
    const address = one(e.tags, 'a');
    const { creator } = addressOf(address);
    if (one(e.tags, 'p') !== creator) badTag('"p" must be the creator named in the table address');
    const hash = one(e.tags, 'rules-hash');
    if (!isHex64(hash)) badTag('"rules-hash" must be 64 lowercase hex characters');
    const version = shortText(one(e.tags, 'v'), 'v');
    const c = record(canonicalContent(e.content), 'content', [
      'deckKey',
      'pok',
      'relays',
      'session',
      'sessionSig',
    ]);
    const deckKey = point(c.deckKey, 'deckKey');
    const pok = pokOf(c.pok, 'pok');
    const relays = relayList(c.relays, 'relays');
    const session = hex64(c.session, 'session');
    const sessionSig = c.sessionSig;
    if (typeof sessionSig !== 'string' || !HEX128.test(sessionSig))
      badContent('sessionSig: expected 128 lowercase hex characters');
    if (!verifySession(sessionSig, session, address, e.pubkey))
      badContent('sessionSig: not a signature by the session key over this table address and npub');
    const agreement = authority(e.tags);
    const deals = named(e.tags, 'deal');
    const commitment = deals[0]?.[1];
    if (
      agreement.referee?.dealer &&
      (deals.length !== 1 || deals[0]?.length !== 3 || !isHex64(commitment) || !isHex64(deals[0]?.[2]))
    )
      badTag('expected a signed dealer commitment and player contribution');
    return {
      id: e.id,
      ...agreement,
      ...(agreement.referee?.dealer && commitment ? { commitment } : {}),
      npub: e.pubkey,
      tableAddress: address,
      creator,
      deckKey,
      pok,
      relays,
      session,
      sessionSig: sessionSig,
      rulesHash: hash,
      version,
    };
  });
}
export function verifyJoin(join) {
  return verifyPok(join.deckKey, join.pok, [join.tableAddress, join.npub, join.session]);
}
export function rulesHash(rules) {
  return bytesToHex(sha256(utf8ToBytes(canonicalJson(rules))));
}
export function rootTemplate(spec, createdAt) {
  const { table, joins } = spec;
  return {
    kind: KIND.root,
    created_at: createdAt,
    tags: [
      ['a', table.address],
      ['game', table.game],
      ['v', table.version],
      ['deadline', String(table.deadline)],
      ['rules-hash', rulesHash(spec.rules)],
      ...(spec.shuffleOrder === 'any' ? [['shuffle-order', 'any']] : []),
      ...joins.map((j, i) => ['e', j.id, j.relays[0] ?? '', `seat:${i}`]),
      ...spec.relays.map((r) => ['relay', r]),
      ...agreement(table.referee),
    ],
    content: canonicalJson({
      rules: spec.rules,
      seats: joins.map((j) => ({ deckKey: encodePoint(j.deckKey), npub: j.npub, session: j.session })),
    }),
  };
}
export function parseRoot(ev) {
  return parseEvent(ev, KIND.root, (e) => {
    const tags = e.tags;
    const address = one(tags, 'a');
    addressOf(address);
    const game = shortText(one(tags, 'game'), 'game');
    const version = shortText(one(tags, 'v'), 'v');
    const deadline = deadlineOf(one(tags, 'deadline'));
    const hash = one(tags, 'rules-hash');
    if (!isHex64(hash)) badTag('"rules-hash" must be 64 lowercase hex characters');
    const orderTags = many(tags, 'shuffle-order');
    if (orderTags.length > 1 || (orderTags.length === 1 && orderTags[0] !== 'any')) {
      badTag('"shuffle-order" must be "any", at most once');
    }
    const eTags = named(tags, 'e');
    if (eTags.length === 0) badTag('expected one "e" tag per seat');
    const joinIds = [];
    eTags.forEach((tag, i) => {
      const [, id, relay, marker] = tag;
      if (tag.length !== 4 || !isHex64(id) || marker !== `seat:${i}`) {
        badTag(`"e" tag ${i} must be ["e", <join id>, <relay>, "seat:${i}"]`);
      }
      if (relay !== '' && !isRelayUrl(relay)) badTag(`"e" tag ${i} has a bad relay hint`);
      if (joinIds.includes(id)) badTag(`join ${id} is listed twice`);
      joinIds.push(id);
    });
    const relays = relayTags(tags);
    const c = record(canonicalContent(e.content), 'content', ['rules', 'seats']);
    const rawSeats = list(c.seats, 'seats');
    if (rawSeats.length !== joinIds.length)
      badContent(`${rawSeats.length} seats but ${joinIds.length} "e" tags`);
    const seats = rawSeats.map((s, i) => {
      const seat = record(s, `seats[${i}]`, ['deckKey', 'npub', 'session']);
      return {
        deckKey: point(seat.deckKey, `seats[${i}].deckKey`),
        npub: hex64(seat.npub, `seats[${i}].npub`),
        session: hex64(seat.session, `seats[${i}].session`),
      };
    });
    return {
      id: e.id,
      creator: e.pubkey,
      ...authority(tags, deadline, relays),
      tableAddress: address,
      game,
      version,
      deadline,
      rulesHash: hash,
      joinIds,
      relays,
      rules: c.rules,
      seats,
      shuffleOrder: orderTags.length === 1 ? 'any' : 'seat',
    };
  });
}
export function validateRoot(root, table, joinsById, modules) {
  const problems = [];
  const add = (p) => void problems.push(p);
  try {
    if (!sameReferee(root.referee, table.referee)) add('the referee differs from the table');
    if (root.referee && JSON.stringify(root.relays) !== JSON.stringify(table.relays))
      add('the official and peer endpoints differ from the table');
    if (root.creator !== table.creator) add('the root is not signed by the table creator');
    if (root.tableAddress !== table.address) add('the root names another table address');
    if (root.game !== table.game) add(`game ${root.game} differs from the table's ${table.game}`);
    if (root.version !== table.version)
      add(`version ${root.version} differs from the table's ${table.version}`);
    if (root.deadline !== table.deadline)
      add(`deadline ${root.deadline} differs from the table's ${table.deadline}`);
    const n = root.seats.length;
    if (n !== table.seats) add(`the root has ${n} seats but the table has ${table.seats}`);
    if (root.joinIds.length !== n) add(`the root lists ${root.joinIds.length} joins for ${n} seats`);
    if (root.referee?.dealer) {
      const commitments = new Set(root.joinIds.map((id) => joinsById.get(id)?.commitment));
      if (commitments.size !== 1 || commitments.has(undefined))
        add('the seats did not agree to the same dealer commitment');
    }
    for (const [i, seat] of root.seats.entries()) {
      const id = root.joinIds[i];
      const join = joinsById.get(id);
      if (join === undefined || join === null) {
        add(`seat ${i}: unknown join ${id}`);
        continue;
      }
      try {
        if (!sameReferee(root.referee, join.referee)) add('a player did not agree to this referee');
        if (root.referee && JSON.stringify(root.relays) !== JSON.stringify(join.relays))
          add('a player did not agree to these official and peer endpoints');
        if (join.id !== id) add(`seat ${i}: the join map holds another event under ${id}`);
        if (join.tableAddress !== table.address) add(`seat ${i}: the join is for another table`);
        if (join.npub !== seat.npub) add(`seat ${i}: the npub differs from its join`);
        if (join.session !== seat.session) add(`seat ${i}: the session differs from its join`);
        if (join.rulesHash !== root.rulesHash) add(`seat ${i}: the join committed to other rules`);
        if (join.version !== root.version)
          add(`seat ${i}: the join committed to version ${join.version}`);
        if (!join.deckKey.equals(seat.deckKey)) add(`seat ${i}: the deck key differs from its join`);
        if (!verifyJoin(join)) add(`seat ${i}: the join's proof of knowledge does not verify`);
      } catch {
        add(`seat ${i}: the join is malformed`);
      }
    }
    const repeated = [
      ['npub', (s) => s.npub],
      ['session', (s) => s.session],
      ['deck key', (s) => s.deckKey.toHex(true)],
    ];
    for (const [what, field] of repeated) {
      const seen = new Set();
      for (const v of root.seats.map(field)) {
        if (seen.has(v)) add(`${what} ${v} is used more than once`);
        seen.add(v);
      }
    }
    const npubs = new Set(root.seats.map((s) => s.npub));
    for (const [i, seat] of root.seats.entries()) {
      if (bytesToHex(seat.deckKey.toBytes(true).slice(1)) === seat.session) {
        add(`seat ${i}: the deck key's x-coordinate equals its session key`);
      }
      if (npubs.has(seat.session)) add(`seat ${i}: the session key is a seat's npub`);
    }
    if (!root.seats.some((s) => s.npub === table.creator)) add('the table creator does not hold a seat');
    const uninvited = root.seats.filter(
      (s) => s.npub !== table.creator && !table.invited.includes(s.npub),
    ).length;
    if (uninvited > table.open) {
      add(`${uninvited} seated npubs are not invited, more than the table's ${table.open} open seats`);
    }
    if (rulesHash(root.rules) !== root.rulesHash) add('the rules-hash tag does not match the rules');
    if (rulesHash(root.rules) !== rulesHash(table.rules)) add("the rules differ from the table's rules");
    if (n > 0 && jointKey(root.seats.map((s) => s.deckKey)).is0()) add('the joint key is the identity');
    const module = modules.get(root.game);
    if (module === undefined) {
      add(`there is no module for game ${root.game}`);
    } else {
      if (module.version !== root.version)
        add(`version ${root.version} is not the module's version ${module.version}`);
      const rules = module.validateRules(root.rules);
      if (!rules.ok) {
        add(`rules rejected by the module: ${rules.error.message}`);
      } else {
        const { min, max } = module.seatRange(rules.value);
        if (n < min || n > max) add(`${n} seats are outside the module's seat range ${min} to ${max}`);
      }
    }
  } catch (e) {
    add(`the root could not be validated: ${reason(e)}`);
  }
  return problems;
}
