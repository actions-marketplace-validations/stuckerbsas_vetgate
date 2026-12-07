const db = require('../db');
class BaseRepo {
  byCustomer(customer) {
    return db.query("SELECT * FROM " + this.table + " WHERE customer = '" + customer + "'"); // EXPECT: SQL_INJ
  }
}
class OrderRepo extends BaseRepo {
  constructor() { super(); this.table = 'orders'; }
}
module.exports = { OrderRepo };
