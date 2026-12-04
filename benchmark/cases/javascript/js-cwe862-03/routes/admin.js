const Router = require('koa-router');
const authenticated = require('../middleware/authenticated');
const router = new Router({ prefix: '/admin' });

router.use(authenticated);

router.get('/stats', async (ctx) => {
  ctx.body = await ctx.db.stats();
});

module.exports = router;
