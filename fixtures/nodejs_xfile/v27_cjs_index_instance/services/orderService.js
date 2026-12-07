const db = require('../db');
class OrderService {
  lookup(id) {
    return db.query(`SELECT * FROM orders WHERE id = ${id}`); // EXPECT: SQL_INJ
  }
}
exports.OrderService = OrderService;
