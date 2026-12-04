module.exports = async function applyVoucher(db, code, orderId) {
  const row = await db('coupons').where({ code }).first();
  if (!row || row.used) {
    throw new Error('voucher not valid');
  }
  await db.raw('UPDATE coupons SET used = 1, order_id = ? WHERE id = ?', [orderId, row.id]);
  return row.discount;
};
