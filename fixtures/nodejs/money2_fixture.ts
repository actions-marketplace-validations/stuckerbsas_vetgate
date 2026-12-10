// FIXTURE-RULES: MONEY_FLOAT, CHARGE_NO_IDEMPOTENCY, BALANCE_LOST_UPDATE, PAYMENT_STATUS_UNCHECKED, CLIENT_BILLING_TERM, CLIENT_QUANTITY_UNBOUNDED, PAID_CALL_UNCAPPED
import express from 'express';
import Stripe from 'stripe';
import Anthropic from '@anthropic-ai/sdk';
import { prisma } from './db';

const router = express.Router();
const stripe = new Stripe(process.env.STRIPE_API_KEY as string);
const anthropic = new Anthropic();

// a decimal string parsed as a float and floored to cents loses a cent
export async function invoiceFamily(rows: { unit_price: string; n: number }[]) {
  const total = rows.reduce((sum, r) => sum + parseFloat(r.unit_price) * r.n, 0); // EXPECT: MONEY_FLOAT
  const amountCents = Math.floor(total * 100); // EXPECT: MONEY_FLOAT
  return amountCents;
}

export async function invoiceFamilySafe(rows: { unitCents: number; n: number }[]) {
  return rows.reduce((sum, r) => sum + r.unitCents * r.n, 0);
}

// an off-session PaymentIntent confirmed in a retried job, no idempotency key
export async function renew(m: { priceCents: number; customer: string; pm: string }) {
  const intent = await stripe.paymentIntents.create({ // EXPECT: CHARGE_NO_IDEMPOTENCY
    amount: m.priceCents,
    currency: 'usd',
    customer: m.customer,
    payment_method: m.pm,
    off_session: true,
    confirm: true,
  });
  return intent.id;
}

export async function renewSafe(m: { id: string; priceCents: number; customer: string; pm: string }) {
  const intent = await stripe.paymentIntents.create(
    { amount: m.priceCents, currency: 'usd', customer: m.customer, payment_method: m.pm, off_session: true, confirm: true },
    { idempotencyKey: `renew-${m.id}` },
  );
  return intent.id;
}

// gift card: read, check, write back an absolute value
export async function redeem(code: string, amountCents: number) {
  const card = await prisma.giftCard.findUnique({ where: { code } });
  if (!card || card.balanceCents < amountCents) {
    throw new Error('insufficient');
  }
  await prisma.giftCard.update({
    where: { id: card.id },
    data: { balanceCents: card.balanceCents - amountCents }, // EXPECT: BALANCE_LOST_UPDATE
  });
}

export async function redeemSafe(code: string, amountCents: number) {
  const card = await prisma.giftCard.findUnique({ where: { code } });
  if (!card || card.balanceCents < amountCents) {
    throw new Error('insufficient');
  }
  await prisma.giftCard.updateMany({
    where: { id: card.id, balanceCents: { gte: amountCents } },
    data: { balanceCents: { decrement: amountCents } },
  });
}

// the success redirect retrieves the session but never reads its payment status
router.get('/checkout/return', async (req, res) => {
  const session = await stripe.checkout.sessions.retrieve(String(req.query.session_id));
  await prisma.order.updateMany({
    where: { id: String(req.query.order) },
    data: { status: 'paid', stripeSessionId: session.id }, // EXPECT: PAYMENT_STATUS_UNCHECKED
  });
  res.redirect('/orders');
});

router.get('/checkout/return-safe', async (req, res) => {
  const session = await stripe.checkout.sessions.retrieve(String(req.query.session_id));
  if (session.payment_status !== 'paid') {
    return res.redirect('/cart');
  }
  await prisma.order.updateMany({ where: { id: String(req.query.order) }, data: { status: 'paid' } });
  res.redirect('/orders');
});

// the client chooses its own tax rate
router.post('/subscribe', async (req, res) => {
  const { planId, taxRateBps } = req.body; // EXPECT: CLIENT_BILLING_TERM
  const plan = await prisma.plan.findUnique({ where: { id: planId } });
  const taxCents = Math.round((plan!.monthlyCents * taxRateBps) / 10000);
  res.json({ taxCents });
});

// a negative quantity lowers the total
router.post('/orders', async (req, res) => {
  let totalCents = 0;
  for (const item of req.body.items) {
    const quantity = Number(item.quantity); // EXPECT: CLIENT_QUANTITY_UNBOUNDED
    const product = await prisma.product.findUnique({ where: { sku: item.sku } });
    totalCents += product!.priceCents * quantity;
  }
  res.json({ totalCents });
});

// every request is a billed LLM call, nothing bounds how many
router.post('/tickets/:id/draft', async (req, res) => {
  const message = await anthropic.messages.create({ // EXPECT: PAID_CALL_UNCAPPED
    model: 'claude-sonnet-5-5',
    max_tokens: 1024,
    messages: [{ role: 'user', content: String(req.body.text) }],
  });
  res.json(message);
});

export default router;
