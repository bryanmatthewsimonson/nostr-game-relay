import { ProtocolError } from './errors.js';
import { PROTO } from './kinds.js';
export function named(tags, name) {
  const out = [];
  for (const tag of tags) if (tag[0] === name) out.push([...tag]);
  return out;
}
export function one(tags, name) {
  const found = named(tags, name);
  if (found.length !== 1) {
    throw new ProtocolError('bad-tag', `expected exactly one "${name}" tag, found ${found.length}`);
  }
  return pairValue(found[0], name);
}
export function many(tags, name) {
  return named(tags, name).map((tag) => pairValue(tag, name));
}
export function requireProto(tags) {
  const found = named(tags, 'proto');
  const tag = found[0];
  if (found.length !== 1 || tag === undefined || tag.length !== 2 || tag[1] !== PROTO) {
    throw new ProtocolError('bad-proto', `expected exactly one ["proto","${PROTO}"] tag`);
  }
}
function pairValue(tag, name) {
  if (tag.length !== 2) throw new ProtocolError('bad-tag', `a "${name}" tag must have exactly 2 items`);
  return tag[1];
}
