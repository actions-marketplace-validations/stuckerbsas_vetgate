const db = require('../db');
exports.create = async (data) => {
  await db.query(`INSERT INTO tickets (title, owner) VALUES ('${data.title}', ${data.owner})`); // EXPECT: SQL_INJ
};
