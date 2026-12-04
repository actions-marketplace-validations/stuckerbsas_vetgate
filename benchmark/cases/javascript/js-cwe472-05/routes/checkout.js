const express = require('express');
const Stripe = require('stripe');
const stripe = new Stripe(process.env.STRIPE_KEY);
const db = require('../db');
const router = express.Router();

router.post('/checkout', async (req, res) => {
  const product = await db.product.findUnique({ where: { id: String(req.body.productId) } });
  if (!product) return res.sendStatus(404);
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{
      price_data: { currency: 'usd', product_data: { name: product.name }, unit_amount: product.priceCents },
      quantity: Math.min(Number(req.body.quantity) || 1, 10),
    }],
    success_url: 'https://shop.example.com/ok',
  });
  res.json({ url: session.url });
});

module.exports = router;
