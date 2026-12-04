const express = require('express');
const Stripe = require('stripe');
const stripe = new Stripe(process.env.STRIPE_KEY);
const router = express.Router();

router.post('/checkout', async (req, res) => {
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{
      price_data: { currency: 'usd', product_data: { name: req.body.name }, unit_amount: req.body.price },
      quantity: 1,
    }],
    success_url: 'https://shop.example.com/ok',
  });
  res.json({ url: session.url });
});

module.exports = router;
