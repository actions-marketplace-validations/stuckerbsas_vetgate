const db = require('../db');
const { toInt } = require('../lib/num');
exports.page = (limit) => db.query(`SELECT * FROM orders LIMIT ${toInt(limit, 20)}`);
