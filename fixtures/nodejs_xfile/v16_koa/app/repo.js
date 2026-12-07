const db = require('./db');
module.exports = {
  byName(name) {
    return db.query("SELECT * FROM users WHERE name = '" + name + "'"); // EXPECT: SQL_INJ
  },
};
