const db = require('../db');
exports.show = async (r, s) => {
  const rows = await db.query(`SELECT * FROM orders WHERE id = '${r.query.id}'`); // EXPECT: SQL_INJ
  s.json(rows);
};
