export function detectContext(html, index) {
  const before = html.slice(0, index);
  const inScript = before.lastIndexOf('<script') > before.lastIndexOf('</script');
  if (inScript) return 'script';
  const lastOpen = before.lastIndexOf('<');
  const lastClose = before.lastIndexOf('>');
  if (lastOpen > lastClose) {
    const tag = before.slice(lastOpen);
    const quotes = (tag.match(/"/g) || []).length + (tag.match(/'/g) || []).length;
    return quotes % 2 === 1 ? 'attribute' : 'tag';
  }
  return 'html';
}
