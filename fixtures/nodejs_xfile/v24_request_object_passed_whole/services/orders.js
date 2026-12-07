const db = require('../db');
exports.lookup = async function (input) {
  return db.query(`SELECT * FROM orders WHERE id = '${input.query.id}'`); // EXPECT: SQL_INJ
};
