export function rankWithForfeits(scores, forfeits, declaredPlaces) {
  const n = scores.length;
  const out = new Set(forfeits.filter((k) => Number.isSafeInteger(k) && k >= 0 && k < n));
  const key = (k) => (declaredPlaces === null ? -scores[k] : declaredPlaces[k]);
  const stay = Array.from({ length: n }, (_, k) => k).filter((k) => !out.has(k));
  const places = Array.from({ length: n }, (_, k) =>
    out.has(k) ? stay.length + 1 : 1 + stay.filter((j) => key(j) < key(k)).length,
  );
  return { places, reason: 'forfeit', scores: [...scores] };
}
