const Router = require('@koa/router');
const repo = require('./repo');
const router = new Router();
router.get('/users', async (ctx) => {
  ctx.body = await repo.byName(ctx.query.name);
});
module.exports = router;
