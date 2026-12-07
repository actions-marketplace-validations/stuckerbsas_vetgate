const db = require('../db');
async function lookup(id) {
  return db.query('SELECT * FROM orders WHERE id = $1', [id]);
}
module.exports = { lookup };
