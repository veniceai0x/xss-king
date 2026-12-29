const enabled = () => Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;

const wrap = (code) => (s) => (enabled() ? `\x1b[${code}m${s}\x1b[0m` : String(s));

export const c = {
  green: wrap('32'),
  red: wrap('31'),
  yellow: wrap('33'),
  cyan: wrap('36'),
  bold: wrap('1'),
  gray: wrap('90'),
};

const KINDS = { ok: c.green, warn: c.yellow, bad: c.red, info: c.cyan };

export function badge(tag, kind = 'info') {
  const fn = KINDS[kind] || c.cyan;
  return `${fn(`[${tag}]`)}`;
}
