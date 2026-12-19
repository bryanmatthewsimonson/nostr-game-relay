// Two signed acknowledgements of a private draw. No application or commercial game rules.
export default {
  id: 'test-draw',
  version: '1.0.0',
  validateRules: (rules) => ({ ok: JSON.stringify(rules) === '{}', value: rules }),
  seatRange: () => ({ min: 2, max: 2 }),
  decks: () => [{ id: 'bag', size: 8 }],
  setup: ({ deckOrders }) => ({ ok: true, value: { seq: 0, private: deckOrders.bag.slice(0, 2) } }),
  view: (state, seat) => ({
    seq: state.seq,
    private: state.private.map((v, i) => (seat === i ? v : null)),
  }),
  pending: (state) =>
    state.seq === 2 ? { type: 'over' } : { type: 'player', seat: state.seq, decision: 'ack' },
  legalActions: (state, seat) => (state.seq === seat ? [{ type: 'ack', n: state.private[seat] }] : []),
  apply: (state, a) => ({
    ok: a.type === 'ack' && a.n === state.private[state.seq],
    state: { ...state, seq: state.seq + 1 },
    events: [],
  }),
  standings: () => [0, 0],
  outcome: (state) => (state.seq === 2 ? { scores: [0, 0], places: [1, 1], reason: 'complete' } : null),
};
