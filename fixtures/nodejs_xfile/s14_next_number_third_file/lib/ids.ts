export function asId(raw: string | null): number {
  const n = Number(raw);
  if (!Number.isInteger(n)) throw new Error('bad id');
  return n;
}
