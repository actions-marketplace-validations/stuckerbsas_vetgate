const db = require('../../db');
exports.lookup = (id) => db.query(`SELECT * FROM orders WHERE id = ${id}`); // EXPECT: SQL_INJ
