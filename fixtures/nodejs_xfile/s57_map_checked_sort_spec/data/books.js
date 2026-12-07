const pool = require('./pool');

async function list({ libraryId, ordering }) {
  const text = `SELECT b.* FROM books b WHERE b.library_id = $1 ORDER BY ${ordering.expr} ${ordering.dir}, ${ordering.key}`;
  const { rows } = await pool.query(text, [libraryId]);
  return rows;
}

module.exports = { list };
