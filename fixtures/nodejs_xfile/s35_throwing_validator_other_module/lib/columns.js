const COLUMNS = new Set(['name', 'created_at', 'total_cents']);
exports.assertColumn = (c) => {
  if (!COLUMNS.has(c)) throw new Error('bad column');
};
