const db = require('../db');
exports.sorted = (sort) => {
  const col = ['name', 'created_at'].includes(sort) ? sort : 'name';
  return db.query(`SELECT * FROM orders ORDER BY ${col}`);
};
