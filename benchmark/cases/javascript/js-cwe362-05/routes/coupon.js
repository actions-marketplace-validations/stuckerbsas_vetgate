const express = require('express');
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
const router = express.Router();

router.post('/coupons/redeem', async (req, res) => {
  const result = await prisma.coupon.updateMany({ where: { code: req.body.code, used: false }, data: { used: true } });
  if (result.count !== 1) return res.status(400).json({ error: 'invalid coupon' });
  res.json({ ok: true });
});

module.exports = router;
