const db = require('../db');
exports.search = async function search(q) {
  return db.query(`SELECT * FROM orders WHERE note LIKE '%${q}%'`); // EXPECT: SQL_INJ
};
