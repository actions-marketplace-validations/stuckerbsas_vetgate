const express = require('express');
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
const router = express.Router();

router.post('/coupons/redeem', async (req, res) => {
  const coupon = await prisma.coupon.findUnique({ where: { code: req.body.code } });
  if (!coupon || coupon.used) return res.status(400).json({ error: 'invalid coupon' });
  await prisma.coupon.update({ where: { code: coupon.code }, data: { used: true } });
  res.json({ discount: coupon.discount });
});

module.exports = router;
