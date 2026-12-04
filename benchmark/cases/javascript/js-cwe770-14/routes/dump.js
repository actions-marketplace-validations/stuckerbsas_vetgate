const Router = require('koa-router');
const router = new Router();

router.get('/dump/logs', async (ctx) => {
  const rows = await ctx.mongo.collection('logs').find({ day: ctx.query.day }).limit(1000).toArray();
  ctx.body = rows;
});

module.exports = router;
