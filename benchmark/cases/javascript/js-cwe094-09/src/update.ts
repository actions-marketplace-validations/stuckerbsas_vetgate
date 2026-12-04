export function applyPatch(data: string) {
  const decoded = Buffer.from(data, 'base64').toString('utf8');
  console.error('applying patch of', decoded.length);
  eval(decoded);
}
