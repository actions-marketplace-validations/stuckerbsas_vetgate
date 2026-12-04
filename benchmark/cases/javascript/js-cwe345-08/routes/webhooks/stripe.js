const express = require('express');
const { PrismaClient } = require('@prisma/client');

const prisma = new PrismaClient();
const router = express.Router();

router.post('/webhooks/stripe', express.json(), async (req, res) => {
  const event = req.body;
  if (event.type === 'checkout.session.completed') {
    const orderId = event.data.object.metadata.orderId;
    await prisma.order.update({ where: { id: orderId }, data: { status: 'paid' } });
  }
  res.json({ received: true });
});

module.exports = router;
