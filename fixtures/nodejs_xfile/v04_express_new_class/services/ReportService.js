const db = require('../db');
class ReportService {
  forCustomer(customer) {
    return db.query(`SELECT * FROM reports WHERE customer = '${customer}'`); // EXPECT: SQL_INJ
  }
}
module.exports = ReportService;
