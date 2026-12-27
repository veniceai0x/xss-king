export function normalize(body) {
  return body
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<uuid>')
    .replace(/\b[0-9a-f]{16,}\b/gi, '<hex>')
    .replace(/\b\d{4}-\d{2}-\d{2}[T ][0-9:.]+/g, '<date>')
    .replace(/\b\d+\b/g, '<num>');
}

export function similarity(a, b) {
  if (a === b) return 1;
  const min = Math.min(a.length, b.length);
  if (min === 0) return 0;
  let same = 0;
  for (let i = 0; i < min; i++) {
    if (a[i] === b[i]) same++;
  }
  return same / Math.max(a.length, b.length);
}
