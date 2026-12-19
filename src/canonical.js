export function canonicalJson(value) {
  return encode(value, '$');
}
function encode(value, path) {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'string':
      return JSON.stringify(value);
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError(`non-finite number at ${path}`);
      if (Object.is(value, -0)) throw new TypeError(`negative zero at ${path}`);
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) {
        const parts = [];
        for (let i = 0; i < value.length; i++) {
          if (!(i in value)) throw new TypeError(`sparse array at ${path}[${i}]`);
          parts.push(encode(value[i], `${path}[${i}]`));
        }
        return `[${parts.join(',')}]`;
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new TypeError(`non-plain object at ${path}`);
      }
      const record = value;
      const keys = Object.keys(record).sort(compareCodeUnits);
      const parts = [];
      for (const key of keys) {
        const v = record[key];
        if (v === undefined) throw new TypeError(`undefined at ${path}.${key}`);
        parts.push(`${JSON.stringify(key)}:${encode(v, `${path}.${key}`)}`);
      }
      return `{${parts.join(',')}}`;
    }
    default:
      throw new TypeError(`unsupported ${typeof value} at ${path}`);
  }
}
export function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}
export function jsonEqual(a, b) {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
  if (Array.isArray(a)) {
    if (!Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (!jsonEqual(a[i], b[i])) return false;
    return true;
  }
  if (Array.isArray(b)) return false;
  const ra = a;
  const rb = b;
  const ka = Object.keys(ra);
  if (ka.length !== Object.keys(rb).length) return false;
  for (const k of ka) if (!Object.hasOwn(rb, k) || !jsonEqual(ra[k], rb[k])) return false;
  return true;
}
export function assertJsonSafe(value) {
  const path = [];
  const where = () => `$${path.map((p) => (typeof p === 'number' ? `[${p}]` : `.${p}`)).join('')}`;
  const walk = (v) => {
    if (v === null) return;
    switch (typeof v) {
      case 'boolean':
      case 'string':
        return;
      case 'number':
        if (!Number.isFinite(v)) throw new TypeError(`non-finite number at ${where()}`);
        if (Object.is(v, -0)) throw new TypeError(`negative zero at ${where()}`);
        return;
      case 'object': {
        if (Array.isArray(v)) {
          for (let i = 0; i < v.length; i++) {
            path.push(i);
            if (!(i in v)) throw new TypeError(`sparse array at ${where()}`);
            walk(v[i]);
            path.pop();
          }
          return;
        }
        const proto = Object.getPrototypeOf(v);
        if (proto !== Object.prototype && proto !== null)
          throw new TypeError(`non-plain object at ${where()}`);
        for (const k in v) {
          path.push(k);
          const child = v[k];
          if (child === undefined) throw new TypeError(`undefined at ${where()}`);
          walk(child);
          path.pop();
        }
        return;
      }
      default:
        throw new TypeError(`unsupported ${typeof v} at ${where()}`);
    }
  };
  walk(value);
}
