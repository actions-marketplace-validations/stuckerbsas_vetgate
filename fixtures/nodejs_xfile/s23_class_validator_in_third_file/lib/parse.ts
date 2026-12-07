export function parseOrderId(raw: unknown): number {
  const id = parseInt(String(raw), 10);
  if (!Number.isSafeInteger(id)) {
    throw new Error('invalid order id');
  }
  return id;
}
