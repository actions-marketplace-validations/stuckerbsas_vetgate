const Koa = require('koa');
const stripe = require('stripe')(process.env.STRIPE_KEY);
const app = new Koa();
const PRICES = { basic: 900, pro: 2900 };

app.use(async (ctx) => {
  if (ctx.path !== '/payment-intent') return;
  const plan = String(ctx.request.body.plan);
  if (!(plan in PRICES)) ctx.throw(400);
  const intent = await stripe.paymentIntents.create({ amount: PRICES[plan], currency: 'eur' });
  ctx.body = { secret: intent.client_secret };
});

app.listen(3000);
