const Router = require('koa-router');
const router = new Router();
const prefs = {};
const ALLOWED_KEYS = ['theme', 'lang', 'density'];

router.post('/prefs', async (ctx) => {
  const { key, value } = ctx.request.body;
  if (!ALLOWED_KEYS.includes(key)) ctx.throw(400, 'unknown preference');
  prefs[key] = value;
  ctx.body = prefs;
});

module.exports = router;
