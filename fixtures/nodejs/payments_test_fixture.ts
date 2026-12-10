// FIXTURE-RULES: CLIENT_TRUSTED_PRICE, PAYMENT_WEBHOOK_UNVERIFIED, COUPON_REUSE_RACE
import express from "express";
import Stripe from "stripe";
import { MercadoPagoConfig, Preference, Payment } from "mercadopago";

const router = express.Router();
const stripe = new Stripe(process.env.STRIPE_KEY as string);
const mp = new MercadoPagoConfig({ accessToken: process.env.MP_TOKEN as string });

router.post("/checkout/session", async (req, res) => {
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: req.body.items.map((i) => ({
      price_data: { currency: "usd", unit_amount: Math.round(i.price * 100) }, // EXPECT: CLIENT_TRUSTED_PRICE
      quantity: i.quantity,
    })),
  });
  res.json({ url: session.url });
});

router.post("/checkout/preference", async (req, res) => {
  const { items } = req.body;
  const pref = await new Preference(mp).create({
    body: { items: items.map(({ title, quantity, price }) => ({ title, quantity, unit_price: price })) }, // EXPECT: CLIENT_TRUSTED_PRICE
  });
  res.json({ id: pref.id });
});

router.post("/process_payment", async (req, res) => {
  const result = await new Payment(mp).create({
    body: {
      transaction_amount: Number(req.body.transaction_amount), // EXPECT: CLIENT_TRUSTED_PRICE
      token: req.body.token,
      payment_method_id: req.body.payment_method_id,
    },
  });
  res.json(result);
});

router.post("/checkout/safe", async (req, res) => {
  const products = await db.product.findMany({ where: { id: { in: req.body.items.map((i) => i.productId) } } });
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: products.map((p) => ({ price_data: { currency: "usd", unit_amount: p.priceCents }, quantity: 1 })), // SAFE: catalog price
  });
  res.json({ url: session.url });
});

router.post("/donate", async (req, res) => {
  const intent = await stripe.paymentIntents.create({ amount: req.body.amount, currency: "usd" }); // EXPECT: CLIENT_TRUSTED_PRICE
  res.json({ secret: intent.client_secret });
});

export async function createOrder(req, res) {
  const order = await prisma.order.create({ data: { productId: req.body.productId, total: req.body.total } }); // EXPECT: CLIENT_TRUSTED_PRICE
  res.json(order);
}

router.post("/webhooks/stripe", express.json(), async (req, res) => {
  const event = req.body; // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
  if (event.type === "checkout.session.completed") {
    await prisma.order.update({ where: { id: event.data.object.metadata.orderId }, data: { status: "paid" } }); // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
  }
  res.sendStatus(200);
});

router.post("/webhooks/mercadopago", async (req, res) => {
  const payment = await new Payment(mp).get({ id: req.body.data.id });
  if (payment.status === "approved") {
    await prisma.order.update({ where: { id: payment.external_reference }, data: { status: "paid" } }); // SAFE: provider fetch first
  }
  res.sendStatus(200);
});

export async function redeemCoupon(code: string, userId: string) {
  const coupon = await prisma.coupon.findUnique({ where: { code } });
  if (!coupon || coupon.used) throw new Error("invalid coupon");
  await prisma.coupon.update({ where: { id: coupon.id }, data: { used: true } }); // EXPECT: COUPON_REUSE_RACE
  return coupon.discount;
}

export async function redeemCouponAtomic(code: string, userId: string) {
  const coupon = await prisma.coupon.findUnique({ where: { code } });
  if (!coupon || coupon.used) throw new Error("invalid coupon");
  const r = await prisma.coupon.updateMany({ where: { id: coupon.id, used: false }, data: { used: true } }); // SAFE: conditional update
  return r.count === 1;
}

export async function redeemCouponRaw(pool, code: string) {
  const { rows } = await pool.query("SELECT id, used, discount FROM coupons WHERE code = $1", [code]);
  const c = rows[0];
  if (!c || c.used) throw new Error("invalid coupon");
  await pool.query("UPDATE coupons SET used = true WHERE id = $1", [c.id]); // EXPECT: COUPON_REUSE_RACE
  return c.discount;
}

export default router;
