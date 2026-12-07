function toId(value) {
  const n = Number.parseInt(value, 10);
  if (Number.isNaN(n)) throw new Error('invalid id');
  return n;
}
module.exports = { toId };
