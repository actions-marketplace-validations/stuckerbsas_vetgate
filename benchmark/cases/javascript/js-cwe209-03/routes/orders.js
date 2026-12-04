const Router = require('koa-router');
const router = new Router();

router.get('/orders', async (ctx) => {
  try {
    ctx.body = await ctx.db.orders.all();
  } catch (e) {
    ctx.status = 500;
    ctx.body = { error: e.message };
  }
});

module.exports = router;
