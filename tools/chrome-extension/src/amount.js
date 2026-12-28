export const XMR = 1000000000000n;
export function format(a, digits = 12) {
  a = BigInt(a); const neg = a < 0n; if (neg) a = -a;
  let f = (a % XMR).toString().padStart(12, '0').slice(0, digits).replace(/0+$/, '');
  return (neg ? '-' : '') + a / XMR + (f ? '.' + f : '');
}
export function parse(s) {
  const m = /^(\d{1,8})?(?:[.,](\d{0,12}))?$/.exec(s.trim());
  if (!m || (!m[1] && !m[2])) return null;
  return BigInt(m[1] || 0) * XMR + BigInt((m[2] || '').padEnd(12, '0'));
}
