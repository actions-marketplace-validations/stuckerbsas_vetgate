const express = require('express');
const Stripe = require('stripe');

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
const router = express.Router();

router.post('/checkout', async (req, res) => {
  const { amount, currency } = req.body;
  const intent = await stripe.paymentIntents.create({ amount: Math.round(Number(amount) * 100), currency });
  res.json({ clientSecret: intent.client_secret });
});

module.exports = router;
