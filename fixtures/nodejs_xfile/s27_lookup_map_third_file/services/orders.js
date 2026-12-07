const db = require('../db');
const { column } = require('../lib/columns');
exports.sorted = (sort) => db.query(`SELECT * FROM orders ORDER BY ${column(sort)}`);
