const Router = require('koa-router');
const crypto = require('crypto');
const router = new Router();

router.post('/session', async (ctx) => {
  const user = await ctx.db.users.byName(ctx.request.body.name);
  const given = crypto.createHash('sha256').update(ctx.request.body.pass).digest('hex');
  if (!user || user.hash !== given) ctx.throw(401);
  ctx.body = { ok: true };
});

module.exports = router;
