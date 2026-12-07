const db = require('../db');
exports.list = (dir) => db.query(`SELECT * FROM orders ORDER BY created_at ${dir}`);
