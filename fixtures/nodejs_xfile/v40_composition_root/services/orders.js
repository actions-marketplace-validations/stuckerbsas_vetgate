exports.createOrders = (db) => ({
  lookup: (id) => db.query(`SELECT * FROM orders WHERE id = ${id}`), // EXPECT: SQL_INJ
});
