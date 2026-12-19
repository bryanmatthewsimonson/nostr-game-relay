import { canonicalJson, packetOrder, SHOW_DECK, shuffle } from './kit.js';
import { checkDealer as check, dealerRandom } from './protocol.js';
import { rankWithForfeits } from './audit.js';
export function dealEngine(module, root, seed, entropy) {
  const specs = module.decks(root.rules, root.seats.length);
  const random = (label) => dealerRandom(seed, entropy, label);
  function apply(g, a) {
    if (module.publicEvents === true) {
      const visible = module.apply(module.view(g.state, null), a);
      if (visible.ok) g.events.push(...visible.events);
    }
    const r = module.apply(g.state, a);
    check(r.ok);
    g.state = r.state;
  }
  function learn(g, deck, pos, card) {
    const r = module.learn(g.state, { deck, pos, card });
    check(r.ok);
    g.state = r.state;
  }
  function settle(g, seq) {
    for (let step = 0; step < 10000; step++) {
      const p = module.pending(g.state);
      const transfer = module.privateSelection?.(g.state);
      if (transfer) {
        const { from, to, id, index, labels } = transfer;
        const card = labels?.[index];
        check(card !== undefined);
        learn(g, 'supplies', id, card);
        apply(g, {
          type: 'transfer',
          actor: from,
          id,
          root: root.id,
          anchor: root.id,
          after: root.id,
          packets: [from, to].sort((a, b) => a - b).map((to) => ({ to, ciphertext: 'dealer-v1' })),
        });
      } else if (p.type === 'reveal') {
        const pos = p.positions[0];
        check(pos !== undefined);
        const card = g.piles[p.deck]?.[pos];
        check(card !== undefined);
        apply(g, { type: 'reveal', actor: 'deck', deck: p.deck, pos, card });
      } else if (p.type === 'grant') apply(g, { type: 'granted', actor: 'deck' });
      else if (p.type === 'shuffle') {
        const plain = module.shufflePlaintexts?.(g.state);
        check(plain?.length && plain.length === p.from.length);
        const order = shuffle(plain, random(`epoch/${p.deck}/${p.epoch}`));
        const installed = module.installDeckOrder?.(g.state, p.epoch, order);
        check(installed?.ok);
        g.state = installed.state;
        const stride = Math.max(
          128,
          2 ** Math.ceil(Math.log2(specs.find((d) => d.id === p.deck)?.size ?? 1)),
        );
        const pile = g.piles[p.deck]?.slice();
        check(pile);
        order.forEach((v, i) => {
          pile[stride * p.epoch + i] = v;
        });
        g.piles[p.deck] = pile;
        apply(g, { type: 'epoch', actor: 'deck', epoch: p.epoch, size: order.length });
      } else if (p.type === 'player' && p.decision === 'contribute') {
        const forced = module.legalActions(g.state, p.seat);
        const action = forced[0];
        check(
          forced.length === 1 &&
            action &&
            typeof action === 'object' &&
            'type' in action &&
            action.type === 'contribute' &&
            module.beaconOf?.(g.state, action) != null,
        );
        apply(g, action);
      } else if (p.type === 'beacon') {
        const { count, sides } = module.rollShape?.(g.state) ?? { count: 2, sides: 6 };
        const rng = random(`roll/${seq}/${step}/${p.id}`);
        apply(g, {
          type: 'rolled',
          actor: 'beacon',
          id: p.id,
          dice: Array.from({ length: count }, () => 1 + rng.int(sides)),
        });
      } else {
        g.outcome = module.outcome(g.state);
        check((p.type === 'over') === (g.outcome !== null));
        return g;
      }
    }
    throw Error('Dealer could not settle the turn');
  }
  return {
    opening() {
      const piles = Object.fromEntries(
        specs.map((deck) => [deck.id, packetOrder(deck, random(`deck/${deck.id}`))]),
      );
      const init = module.setup({
        mode: 'full',
        rules: root.rules,
        seats: root.seats.length,
        deckOrders: piles,
      });
      check(init.ok);
      return settle({ state: init.value, piles, events: [], stop: null, outcome: null }, 0);
    },
    step(prev, seat, seq, choice) {
      const g = { ...prev, piles: { ...prev.piles }, events: [] };
      const p = module.pending(g.state);
      check(!g.outcome && !g.stop && p.type === 'player');
      if ('resign' in choice || 'timeout' in choice) {
        const resign = 'resign' in choice;
        check(resign || seat === p.seat);
        g.stop = { reason: resign ? 'resign' : 'timeout', seat };
        if (seq === 1) return g;
        g.outcome = {
          ...rankWithForfeits(module.standings(g.state), [seat], null),
          unrated: true,
          ...(resign ? { reason: 'resign', endedBy: { type: 'resign', seat } } : {}),
        };
        return g;
      }
      check(p.seat === seat);
      const wanted = canonicalJson(choice.action);
      let action = module.legalActions(g.state, seat).find((a) => canonicalJson(a) === wanted);
      if (action === undefined) {
        const validated = module.validateIntent?.(g.state, seat, choice.action);
        check(validated?.ok);
        action = validated.value;
      }
      const show = module.privateShow?.(g.state);
      if (
        show &&
        action &&
        typeof action === 'object' &&
        'type' in action &&
        action.type === 'show' &&
        'pos' in action
      ) {
        check(typeof action.pos === 'number' && show.from === seat);
        const card = g.piles[specs[0]?.id ?? '']?.[action.pos];
        check(card !== undefined);
        apply(g, { type: 'show', actor: seat, id: show.id, packet: 'dealer-v1' });
        learn(g, SHOW_DECK, show.id, card);
      } else apply(g, action);
      return settle(g, seq);
    },
  };
}
