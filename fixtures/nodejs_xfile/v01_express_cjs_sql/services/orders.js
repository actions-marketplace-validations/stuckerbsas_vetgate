const db = require('../db');
async function lookup(id) {
  return db.query(`SELECT * FROM orders WHERE id = '${id}'`); // EXPECT: SQL_INJ
}
module.exports = { lookup };
