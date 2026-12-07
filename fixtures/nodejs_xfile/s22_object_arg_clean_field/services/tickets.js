const db = require('../db');
exports.create = async (data) => {
  await db.query('INSERT INTO tickets (title, owner) VALUES ($1, $2)', [data.title, data.owner]);
  return db.query(`SELECT * FROM owners WHERE id = ${data.owner}`);
};
