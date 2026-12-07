const db = require('../db');
exports.searchByNote = (note) => db.query(`SELECT * FROM orders WHERE note = '${note}'`); // EXPECT: SQL_INJ
