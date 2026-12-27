export function detectContext(html, index) {
  const before = html.slice(0, index);
  const scriptOpen = before.lastIndexOf('<script');
  const scriptClose = before.lastIndexOf('</script');
  if (scriptOpen > scriptClose) {
    const content = before.slice(scriptOpen).replace(/\\(['"`])/g, '');
    const quotes = [
      ['"', 'double'],
      ["'", 'single'],
      ['`', 'backtick'],
    ];
    for (const [q, name] of quotes) {
      const count = content.split(q).length - 1;
      if (count % 2 === 1) return `script-string:${name}`;
    }
    return 'script';
  }
  const lastOpen = before.lastIndexOf('<');
  const lastClose = before.lastIndexOf('>');
  if (lastOpen > lastClose) {
    const tag = before.slice(lastOpen);
    const quotes = (tag.match(/"/g) || []).length + (tag.match(/'/g) || []).length;
    return quotes % 2 === 1 ? 'attribute' : 'tag';
  }
  return 'html';
}
