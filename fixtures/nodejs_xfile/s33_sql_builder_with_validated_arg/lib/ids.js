exports.toId = (v) => {
  const n = parseInt(v, 10);
  if (Number.isNaN(n)) throw new Error('bad id');
  return n;
};
