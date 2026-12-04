const Router = require('koa-router');
const router = new Router();
const prefs = {};

router.post('/prefs', async (ctx) => {
  const { key, value } = ctx.request.body;
  prefs[key] = value;
  ctx.body = prefs;
});

module.exports = router;
