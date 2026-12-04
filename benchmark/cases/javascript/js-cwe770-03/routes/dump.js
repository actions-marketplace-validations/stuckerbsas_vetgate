const Router = require('koa-router');
const router = new Router();

router.get('/dump/logs', async (ctx) => {
  const rows = await ctx.mongo.collection('logs').find({}).toArray();
  ctx.body = rows;
});

module.exports = router;
