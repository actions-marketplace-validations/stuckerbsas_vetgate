const Router = require('koa-router');
const router = new Router();

router.post('/ipn/paypal', async (ctx) => {
  const body = ctx.request.body;
  if (body.payment_status === 'Completed') {
    await ctx.db.orders.update({ id: body.custom }, { status: 'paid' });
  }
  ctx.status = 200;
});

module.exports = router;
