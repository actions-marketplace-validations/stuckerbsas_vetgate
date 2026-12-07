const db = require('../db');
exports.show = async (r, s) => {
  const id = Number(r.query.id);
  s.json(await db.query(`SELECT * FROM orders WHERE id = ${id}`));
};
