import { range, shuffle } from './prng.js';
function firstRound(deck) {
  if (deck.partitions === undefined) return [{ offset: 0, size: deck.size }];
  let offset = 0;
  return deck.partitions.map((g) => {
    const group = { offset, size: g.size };
    offset += g.size;
    return group;
  });
}
export function packetOrder(deck, rng) {
  const order = [];
  for (const g of firstRound(deck)) {
    order.push(
      ...shuffle(
        range(g.size).map((n) => n + g.offset),
        rng,
      ),
    );
  }
  for (const g of deck.secondRound ?? []) {
    const mixed = shuffle(
      g.positions.map((p) => order[p]),
      rng,
    );
    g.positions.forEach((p, i) => {
      order[p] = mixed[i];
    });
  }
  return order;
}
