import db from '../db.js';
export default {
  lookup(id) {
    return db.query(`SELECT * FROM orders WHERE id = ${id}`); // EXPECT: SQL_INJ
  },
};
