import { eventBytes, MAX_EVENT_BYTES, verifyEvent } from './protocol.js';
export const DEFAULT_BACKOFF_MS = [1000, 2000, 5000, 10_000, 30_000];
export const PUBLISH_TIMEOUT_MS = 10_000;
export const EOSE_TIMEOUT_MS = 8000;
export const DEAD_AFTER_MS = 120_000;
const OPEN = 1;
export class RelayPool {
  #WS;
  #backoff;
  #publishTimeout;
  #eoseTimeout;
  #deadAfter;
  #relays;
  #subs = new Map();
  #nextSub = 1;
  #closed = false;
  constructor(urls, opts) {
    this.#WS = opts.WebSocket;
    this.#backoff = opts.backoffMs && opts.backoffMs.length > 0 ? opts.backoffMs : DEFAULT_BACKOFF_MS;
    this.#publishTimeout = opts.publishTimeoutMs ?? PUBLISH_TIMEOUT_MS;
    this.#eoseTimeout = opts.eoseTimeoutMs ?? EOSE_TIMEOUT_MS;
    this.#deadAfter = opts.deadAfterMs ?? DEAD_AFTER_MS;
    this.#relays = [];
    this.addRelays(urls);
  }
  status() {
    return this.#relays.map((r) => ({ url: r.url, state: r.state }));
  }
  addRelays(urls) {
    if (this.#closed) return;
    for (const url of urls) {
      if (this.#relays.some((r) => r.url === url)) continue;
      const r = {
        url,
        ws: null,
        state: 'closed',
        attempt: 0,
        reconnect: null,
        pending: new Map(),
        downSince: null,
      };
      this.#relays.push(r);
      this.#connect(r);
    }
  }
  publish(ev, urls) {
    const frame = JSON.stringify(['EVENT', ev]);
    if (urls !== undefined) this.addRelays(urls);
    const targets = urls === undefined ? this.#relays : this.#relays.filter((r) => urls.includes(r.url));
    return Promise.all(
      targets.map(
        (r) =>
          new Promise((resolve) => {
            if (this.#closed) return resolve({ url: r.url, ok: false, message: 'closed' });
            const existing = r.pending.get(ev.id);
            const settle = (res) => {
              const p = r.pending.get(ev.id);
              if (p) clearTimeout(p.timer);
              r.pending.delete(ev.id);
              resolve({ url: r.url, ...res });
            };
            if (existing) {
              const first = existing.settle;
              existing.settle = (res) => {
                first(res);
                resolve({ url: r.url, ...res });
              };
              return;
            }
            const timer = setTimeout(
              () => r.pending.get(ev.id)?.settle({ ok: false, message: 'timeout' }),
              this.#publishTimeout,
            );
            r.pending.set(ev.id, { event: ev, frame, sent: false, timer, settle });
            this.#flush(r);
          }),
      ),
    );
  }
  subscribe(filters, onEvent, onEose, opts = {}) {
    const sub = {
      id: `bg-${this.#nextSub++}`,
      filters,
      onEvent,
      onEose,
      seen: new Set(),
      eosed: new Set(),
      answered: new Set(),
      eoseFired: false,
      eoseTimer: null,
    };
    this.#subs.set(sub.id, sub);
    sub.eoseTimer = setTimeout(() => {
      sub.eoseTimer = null;
      this.#fireEose(sub, true);
    }, opts.eoseTimeoutMs ?? this.#eoseTimeout);
    for (const r of this.#relays) if (this.#isOpen(r)) this.#sendReq(r, sub);
    for (const r of this.#relays) if (r.state === 'closed') sub.answered.add(r.url);
    this.#checkEose(sub);
    return () => {
      if (this.#subs.get(sub.id) !== sub) return;
      this.#subs.delete(sub.id);
      this.#clearEoseTimer(sub);
      for (const r of this.#relays)
        if (this.#isOpen(r)) this.#send(r, JSON.stringify(['CLOSE', sub.id]));
    };
  }
  close() {
    if (this.#closed) return;
    this.#closed = true;
    for (const sub of this.#subs.values()) this.#clearEoseTimer(sub);
    this.#subs.clear();
    for (const r of this.#relays) {
      if (r.reconnect) clearTimeout(r.reconnect);
      r.reconnect = null;
      const ws = r.ws;
      r.ws = null;
      r.state = 'closed';
      if (ws) {
        detach(ws);
        try {
          ws.close();
        } catch {}
      }
      for (const p of [...r.pending.values()]) p.settle({ ok: false, message: 'closed' });
    }
  }
  #isOpen(r) {
    return r.state === 'open' && r.ws !== null && r.ws.readyState === OPEN;
  }
  #connect(r) {
    if (this.#closed) return;
    r.reconnect = null;
    r.downSince ??= Date.now();
    let ws;
    try {
      ws = new this.#WS(r.url);
    } catch {
      r.ws = null;
      r.state = 'closed';
      this.#onDown(r);
      return;
    }
    r.ws = ws;
    r.state = 'connecting';
    ws.onopen = () => {
      if (r.ws !== ws || this.#closed) return;
      r.state = 'open';
      r.attempt = 0;
      r.downSince = null;
      for (const sub of this.#subs.values()) {
        sub.answered.delete(r.url);
        this.#sendReq(r, sub);
      }
      for (const p of r.pending.values()) p.sent = false;
      this.#flush(r);
    };
    ws.onmessage = (ev) => {
      if (r.ws !== ws || this.#closed) return;
      this.#onMessage(r, ev.data);
    };
    ws.onerror = () => {};
    ws.onclose = () => {
      if (r.ws !== ws || this.#closed) return;
      detach(ws);
      r.ws = null;
      r.state = 'closed';
      this.#onDown(r);
    };
  }
  #onDown(r) {
    r.downSince ??= Date.now();
    for (const p of r.pending.values()) p.sent = false;
    for (const sub of this.#subs.values()) {
      sub.answered.add(r.url);
      this.#checkEose(sub);
    }
    if (this.#closed) return;
    const delay = this.#backoff[Math.min(r.attempt, this.#backoff.length - 1)] ?? 1000;
    r.attempt++;
    r.reconnect = setTimeout(() => this.#connect(r), delay);
  }
  #send(r, frame) {
    try {
      r.ws?.send(frame);
    } catch {}
  }
  #sendReq(r, sub) {
    this.#send(r, JSON.stringify(['REQ', sub.id, ...sub.filters]));
  }
  #flush(r) {
    if (!this.#isOpen(r)) return;
    for (const p of r.pending.values()) {
      if (p.sent) continue;
      p.sent = true;
      this.#send(r, p.frame);
    }
  }
  #checkEose(sub) {
    if (sub.eoseFired || !this.#subs.has(sub.id)) return;
    if (!this.#relays.every((r) => sub.answered.has(r.url))) return;
    this.#fireEose(sub);
  }
  #fireEose(sub, timedOut = false) {
    if (sub.eoseFired || this.#subs.get(sub.id) !== sub) return;
    sub.eoseFired = true;
    this.#clearEoseTimer(sub);
    const onEose = sub.onEose;
    if (onEose === undefined) return;
    const now = Date.now();
    const info = {
      eose: sub.eosed.size,
      relays: this.#relays.length,
      timedOut,
      eosedUrls: [...sub.eosed],
      deadUrls: this.#relays
        .filter((r) => r.downSince !== null && now - r.downSince >= this.#deadAfter)
        .map((r) => r.url),
    };
    queueMicrotask(() => {
      if (this.#subs.get(sub.id) !== sub) return;
      try {
        onEose(info);
      } catch {}
    });
  }
  #clearEoseTimer(sub) {
    if (sub.eoseTimer !== null) clearTimeout(sub.eoseTimer);
    sub.eoseTimer = null;
  }
  #onMessage(r, data) {
    if (typeof data !== 'string') return;
    let msg;
    try {
      msg = JSON.parse(data);
    } catch {
      return;
    }
    if (!Array.isArray(msg)) return;
    switch (msg[0]) {
      case 'EVENT': {
        const sub = typeof msg[1] === 'string' ? this.#subs.get(msg[1]) : undefined;
        if (!sub) return;
        const ev = msg[2];
        if (typeof ev !== 'object' || ev === null) return;
        if (eventBytes(ev) > MAX_EVENT_BYTES || !verifyEvent(ev)) return;
        if (sub.seen.has(ev.id)) return;
        sub.seen.add(ev.id);
        try {
          sub.onEvent(ev, r.url);
        } catch {}
        return;
      }
      case 'EOSE':
      case 'CLOSED': {
        const sub = typeof msg[1] === 'string' ? this.#subs.get(msg[1]) : undefined;
        if (!sub) return;
        sub.answered.add(r.url);
        if (msg[0] === 'EOSE') sub.eosed.add(r.url);
        this.#checkEose(sub);
        return;
      }
      case 'OK': {
        const id = msg[1];
        if (typeof id !== 'string') return;
        const p = r.pending.get(id);
        if (!p) return;
        p.settle({ ok: msg[2] === true, message: typeof msg[3] === 'string' ? msg[3] : '' });
        return;
      }
      default:
        return;
    }
  }
}
function detach(ws) {
  ws.onopen = null;
  ws.onmessage = null;
  ws.onclose = null;
  ws.onerror = null;
}
