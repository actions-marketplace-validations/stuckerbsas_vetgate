const Koa = require('koa');
const stripe = require('stripe')(process.env.STRIPE_KEY);
const app = new Koa();

app.use(async (ctx) => {
  if (ctx.path !== '/payment-intent') return;
  const { amount } = ctx.request.body;
  const intent = await stripe.paymentIntents.create({ amount: amount, currency: 'eur' });
  ctx.body = { secret: intent.client_secret };
});

app.listen(3000);
