const db = require('../db');
class OrderService {
  async byId(id) {
    return db.query('SELECT * FROM orders WHERE id = ' + id); // EXPECT: SQL_INJ
  }
}
module.exports = new OrderService();
