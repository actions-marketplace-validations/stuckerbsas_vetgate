const { Pool } = require('pg');
const pool = new Pool();

async function redeem(code, userId) {
  const { rows } = await pool.query('SELECT * FROM coupons WHERE code = $1', [code]);
  const coupon = rows[0];
  if (!coupon || coupon.used) throw new Error('coupon unavailable');
  await pool.query('UPDATE coupons SET used = true, used_by = $2 WHERE code = $1', [code, userId]);
  return coupon.discount;
}

module.exports = { redeem };
