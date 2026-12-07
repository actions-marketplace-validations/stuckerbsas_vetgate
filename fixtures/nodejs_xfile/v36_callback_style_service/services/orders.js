const db = require('../db');
exports.lookup = function (id, cb) {
  db.query('SELECT * FROM orders WHERE id = ' + id, cb); // EXPECT: SQL_INJ
};
