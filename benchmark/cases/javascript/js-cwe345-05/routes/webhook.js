const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_KEY);
const db = require('../db');
const router = express.Router();

router.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_WHSEC);
  } catch (e) {
    return res.sendStatus(400);
  }
  if (event.type === 'checkout.session.completed') {
    await db.order.update({ where: { id: event.data.object.client_reference_id }, data: { status: 'paid' } });
  }
  res.sendStatus(200);
});

module.exports = router;
