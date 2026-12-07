const { Pool } = require('pg');
const pool = new Pool();
async function pending(req) {
  const r = await pool.query(`SELECT id FROM ${req.tenant.schema}.jobs WHERE done = false`); // EXPECT: SQL_INJ
  return r.rows;
}
module.exports = { pending };
