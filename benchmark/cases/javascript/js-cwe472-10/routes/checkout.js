const express = require('express');
const Stripe = require('stripe');

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
const router = express.Router();
const PRICE_IDS = { basic: 'price_1Nabc', pro: 'price_1Ndef' };

router.post('/checkout', async (req, res) => {
  const { plan, quantity } = req.body;
  const session = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price: PRICE_IDS[plan], quantity: Number(quantity) }], success_url: 'https://shop.acme.io/ok', cancel_url: 'https://shop.acme.io/cart' });
  res.json({ url: session.url });
});

module.exports = router;
