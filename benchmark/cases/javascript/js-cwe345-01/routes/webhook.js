const express = require('express');
const db = require('../db');
const router = express.Router();

router.post('/webhooks/stripe', express.json(), async (req, res) => {
  const event = req.body;
  if (event.type === 'checkout.session.completed') {
    await db.order.update({ where: { id: event.data.object.client_reference_id }, data: { status: 'paid' } });
  }
  res.sendStatus(200);
});

module.exports = router;
