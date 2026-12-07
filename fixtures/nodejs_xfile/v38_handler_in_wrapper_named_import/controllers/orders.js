const db = require('../db');
async function show(request, response) {
  const rows = await db.query('SELECT * FROM orders WHERE owner = ' + request.params.owner); // EXPECT: SQL_INJ
  response.json(rows);
}
module.exports = { show };
