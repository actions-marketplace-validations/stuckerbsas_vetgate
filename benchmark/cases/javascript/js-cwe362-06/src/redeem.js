const { Pool } = require('pg');
const pool = new Pool();

async function redeem(code, userId) {
  const { rows } = await pool.query(
    'UPDATE coupons SET used = true, used_by = $2 WHERE code = $1 AND used = false RETURNING discount',
    [code, userId],
  );
  if (!rows.length) throw new Error('coupon unavailable');
  return rows[0].discount;
}

module.exports = { redeem };
